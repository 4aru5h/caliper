//! Work that runs in the background while the window stays responsive.

use std::path::PathBuf;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::Instant;

use caliper_crawler::CrawlProgress;
use caliper_engine::jobs::{Job, JobProgress};
use eframe::egui;
use tokio::runtime::Runtime;
use tokio::task::JoinHandle;

/// A result that arrives later.
pub struct Pending<T> {
    receiver: Receiver<T>,
}

impl<T: Send + 'static> Pending<T> {
    /// Runs blocking work, such as printing a PDF, on another thread.
    pub fn blocking(
        runtime: &Runtime,
        ctx: &egui::Context,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Self {
        let (sender, receiver) = channel();
        let ctx = ctx.clone();
        runtime.spawn_blocking(move || {
            let _ = sender.send(work());
            ctx.request_repaint();
        });
        Self { receiver }
    }

    /// Runs async work, such as a download.
    pub fn future(
        runtime: &Runtime,
        ctx: &egui::Context,
        work: impl Future<Output = T> + Send + 'static,
    ) -> Self {
        let (sender, receiver) = channel();
        let ctx = ctx.clone();
        runtime.spawn(async move {
            let _ = sender.send(work.await);
            ctx.request_repaint();
        });
        Self { receiver }
    }

    pub fn poll(&self) -> Option<T> {
        self.receiver.try_recv().ok()
    }
}

/// How a scan plans its work, which may need the network.
pub type Plan = std::pin::Pin<Box<dyn Future<Output = Result<Vec<Job>, String>> + Send + 'static>>;

/// What a running scan reports.
pub enum Event {
    /// A part of the scan, such as the website or the domain, started.
    Part(String),
    Progress(JobProgress),
    Warning(String),
    /// The results so far are saved in the project.
    Saved(PathBuf),
    Failed(String),
    Finished,
}

/// One line of the scan's activity log.
pub struct Line {
    pub at: f32,
    pub text: String,
    pub kind: LineKind,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum LineKind {
    Step,
    Request,
    Problem,
    Done,
}

/// A scan in progress, or the last one, until another starts.
pub struct Scan {
    pub title: String,
    pub started: Instant,
    pub finished: Option<f32>,
    pub status: String,
    pub log: Vec<Line>,
    pub pages: usize,
    pub scripts: usize,
    pub addresses: (usize, usize),
    pub devices: usize,
    pub saved: Option<PathBuf>,
    pub failed: Option<String>,
    pub warnings: Vec<String>,
    receiver: Receiver<Event>,
    handle: JoinHandle<()>,
}

impl Scan {
    /// Plans, then runs each part and saves its results in `path`. A failure
    /// of the first part, the website or what was asked for, stops the scan;
    /// later parts can fail without losing what came before.
    pub fn start(
        runtime: &Runtime,
        ctx: &egui::Context,
        title: String,
        plan: Plan,
        path: PathBuf,
    ) -> Self {
        let (sender, receiver) = channel();
        let ctx = ctx.clone();
        let handle = runtime.spawn(run(plan, path, sender, ctx));
        Self {
            title,
            started: Instant::now(),
            finished: None,
            status: "Getting ready".to_owned(),
            log: Vec::new(),
            pages: 0,
            scripts: 0,
            addresses: (0, 0),
            devices: 0,
            saved: None,
            failed: None,
            warnings: Vec::new(),
            receiver,
            handle,
        }
    }

    pub fn is_running(&self) -> bool {
        self.finished.is_none()
    }

    pub fn elapsed(&self) -> f32 {
        self.finished
            .unwrap_or_else(|| self.started.elapsed().as_secs_f32())
    }

    pub fn stop(&mut self) {
        self.handle.abort();
        if self.is_running() {
            self.failed = Some("Stopped. Results saved before stopping are kept.".to_owned());
            self.finish();
        }
    }

    fn finish(&mut self) {
        self.finished = Some(self.started.elapsed().as_secs_f32());
    }

    fn note(&mut self, text: impl Into<String>, kind: LineKind) {
        let at = self.started.elapsed().as_secs_f32();
        self.log.push(Line {
            at,
            text: text.into(),
            kind,
        });
        // Keep the log short enough to draw quickly.
        if self.log.len() > 2_000 {
            self.log.drain(..500);
        }
    }

    /// Takes in what happened since the last frame. Returns the project file
    /// whenever new results were saved in it.
    pub fn update(&mut self) -> Option<PathBuf> {
        let mut saved = None;
        while let Ok(event) = self.receiver.try_recv() {
            match event {
                Event::Part(part) => {
                    self.status = format!("Scanning {part}");
                    self.note(format!("Started {part}"), LineKind::Step);
                }
                Event::Progress(progress) => self.progress(progress),
                Event::Warning(text) => {
                    self.note(text.clone(), LineKind::Problem);
                    self.warnings.push(text);
                }
                Event::Saved(path) => {
                    self.note(format!("Saved to {}", path.display()), LineKind::Done);
                    self.saved = Some(path.clone());
                    saved = Some(path);
                }
                Event::Failed(error) => {
                    self.note(error.clone(), LineKind::Problem);
                    self.failed = Some(error);
                    self.status = "Stopped".to_owned();
                    self.finish();
                }
                Event::Finished => {
                    self.status = "Finished".to_owned();
                    self.note("Finished", LineKind::Done);
                    self.finish();
                }
            }
        }
        saved
    }

    fn progress(&mut self, progress: JobProgress) {
        match progress {
            JobProgress::Crawl(CrawlProgress::PageFetched {
                url,
                status,
                pages_crawled,
                max_pages,
            }) => {
                self.pages = pages_crawled;
                self.status = format!("Fetched {pages_crawled} of up to {max_pages} pages");
                self.note(format!("{status}  {url}"), LineKind::Request);
            }
            JobProgress::Crawl(CrawlProgress::ScriptFetched {
                url,
                scripts_fetched,
            }) => {
                self.scripts = scripts_fetched;
                self.note(format!("script  {url}"), LineKind::Request);
            }
            JobProgress::Crawl(CrawlProgress::RequestError { url, message, .. }) => {
                self.note(format!("failed  {url}: {message}"), LineKind::Problem);
            }
            JobProgress::Crawl(CrawlProgress::CoverageWarning { message }) => {
                self.note(message, LineKind::Problem);
            }
            JobProgress::Crawl(CrawlProgress::Step(step)) | JobProgress::Step(step) => {
                self.status = step.clone();
                self.note(step, LineKind::Step);
            }
            JobProgress::Network(progress) => {
                self.addresses = (progress.addresses_done, progress.addresses);
                self.devices = progress.devices;
                self.status = if progress.addresses == 1 && progress.ports_total > 0 {
                    format!(
                        "Checked {} of {} ports",
                        progress.ports_done, progress.ports_total
                    )
                } else {
                    format!(
                        "Checked {} of {} addresses, {} devices answered",
                        progress.addresses_done, progress.addresses, progress.devices
                    )
                };
            }
        }
    }
}

async fn run(plan: Plan, path: PathBuf, sender: Sender<Event>, ctx: egui::Context) {
    let send = |event: Event| {
        let _ = sender.send(event);
        ctx.request_repaint();
    };
    let jobs = match plan.await {
        Ok(jobs) => jobs,
        Err(error) => return send(Event::Failed(error)),
    };
    if let Some(first) = jobs.first()
        && let Err(error) = first.check_file(&path)
    {
        return send(Event::Failed(error.to_string()));
    }
    for (index, job) in jobs.into_iter().enumerate() {
        let part = job.target();
        send(Event::Part(part.clone()));
        let mut on_progress = |progress: JobProgress| {
            let _ = sender.send(Event::Progress(progress));
            ctx.request_repaint();
        };
        let results = match job.run(&mut on_progress).await {
            Ok(results) => results,
            Err(error) if index == 0 => return send(Event::Failed(error.to_string())),
            Err(error) => {
                send(Event::Warning(format!("{part} was skipped: {error}")));
                continue;
            }
        };
        for warning in &results.warnings {
            send(Event::Warning(format!("Not checked: {warning}")));
        }
        match job.save(&path, results) {
            Ok(_) => send(Event::Saved(path.clone())),
            Err(error) => return send(Event::Failed(error.to_string())),
        }
    }
    send(Event::Finished);
}
