//! The window: its tabs, the open project and what runs in the background.

use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime};

use caliper_core::AssessmentProject;
use eframe::egui::{self, RichText};
use serde::{Deserialize, Serialize};
use tokio::runtime::Runtime;

use crate::findings::FindingsView;
use crate::report::ReportView;
use crate::scan::ScanForm;
use crate::settings::SettingsView;
use crate::tasks;
use crate::theme;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Tab {
    Dashboard,
    Scan,
    Findings,
    Explorer,
    Report,
    Settings,
}

impl Tab {
    const ALL: [Self; 6] = [
        Self::Dashboard,
        Self::Scan,
        Self::Findings,
        Self::Explorer,
        Self::Report,
        Self::Settings,
    ];

    fn name(self) -> &'static str {
        match self {
            Self::Dashboard => "Dashboard",
            Self::Scan => "New scan",
            Self::Findings => "Findings",
            Self::Explorer => "Site map",
            Self::Report => "Report",
            Self::Settings => "Settings",
        }
    }

    fn needs_project(self) -> bool {
        matches!(self, Self::Findings | Self::Explorer | Self::Report)
    }
}

/// What is remembered between runs. Never names of people who authorized
/// scans, and never API keys.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Remembered {
    pub recent: Vec<PathBuf>,
    pub nerd: bool,
    pub projects_dir: Option<PathBuf>,
    pub last_project: Option<PathBuf>,
}

/// The project on screen, and when its file last changed.
pub struct Open {
    pub path: PathBuf,
    pub project: AssessmentProject,
    modified: Option<SystemTime>,
}

pub struct Message {
    pub text: String,
    pub good: bool,
    pub at: Instant,
}

pub struct App {
    pub runtime: Runtime,
    pub tab: Tab,
    pub open: Option<Open>,
    pub remembered: Remembered,
    pub scan_form: ScanForm,
    pub scan: Option<tasks::Scan>,
    pub findings: FindingsView,
    pub explorer: crate::explorer::ExplorerView,
    pub report: ReportView,
    pub settings: SettingsView,
    pub message: Option<Message>,
    last_file_check: Instant,
}

const STORAGE_KEY: &str = "caliper";

impl App {
    pub fn new(creation: &eframe::CreationContext<'_>, project: Option<PathBuf>) -> Self {
        theme::apply(&creation.egui_ctx);
        let remembered: Remembered = creation
            .storage
            .and_then(|storage| eframe::get_value(storage, STORAGE_KEY))
            .unwrap_or_default();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(4)
            .build()
            .expect("the background runtime starts");
        let mut app = Self {
            runtime,
            tab: Tab::Dashboard,
            open: None,
            scan_form: ScanForm::default(),
            scan: None,
            findings: FindingsView::default(),
            explorer: Default::default(),
            report: ReportView::default(),
            settings: SettingsView::default(),
            message: None,
            last_file_check: Instant::now(),
            remembered,
        };
        if let Some(path) = project {
            app.open_project(&path);
            if app.open.is_some() {
                app.tab = Tab::Findings;
            }
        } else if let Some(path) = app.remembered.last_project.clone()
            && path.exists()
        {
            app.open_project(&path);
        }
        app
    }

    pub fn projects_dir(&self) -> PathBuf {
        if let Some(dir) = &self.remembered.projects_dir {
            return dir.clone();
        }
        let home = std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        let documents = home.join("Documents");
        if documents.is_dir() {
            documents.join("Caliper")
        } else {
            home.join("Caliper")
        }
    }

    pub fn tell(&mut self, text: impl Into<String>, good: bool) {
        self.message = Some(Message {
            text: text.into(),
            good,
            at: Instant::now(),
        });
    }

    pub fn open_project(&mut self, path: &Path) {
        match AssessmentProject::load(path) {
            Ok(project) => {
                let modified = modified(path);
                self.open = Some(Open {
                    path: path.to_owned(),
                    project,
                    modified,
                });
                self.findings = FindingsView::default();
                self.explorer = Default::default();
                self.report = ReportView::default();
                self.remembered.recent.retain(|known| known != path);
                self.remembered.recent.insert(0, path.to_owned());
                self.remembered.recent.truncate(8);
                self.remembered.last_project = Some(path.to_owned());
            }
            Err(error) => self.tell(format!("Could not open {}: {error}", path.display()), false),
        }
    }

    pub fn choose_project(&mut self) {
        let dialog = rfd::FileDialog::new()
            .set_title("Open a Caliper project")
            .add_filter("Caliper project", &["json"])
            .set_directory(self.projects_dir());
        if let Some(path) = dialog.pick_file() {
            self.open_project(&path);
            if self.open.is_some() {
                self.tab = Tab::Findings;
            }
        }
    }

    pub fn close_project(&mut self) {
        self.open = None;
        self.remembered.last_project = None;
        self.tab = Tab::Dashboard;
    }

    /// Changes the open project, reading the file first so that changes made
    /// elsewhere, such as by a scan, are kept.
    pub fn change(
        &mut self,
        edit: impl FnOnce(&mut AssessmentProject) -> Result<(), String>,
    ) -> bool {
        let Some(open) = &self.open else {
            return false;
        };
        let path = open.path.clone();
        let result = AssessmentProject::load(&path)
            .map_err(|error| error.to_string())
            .and_then(|mut project| {
                edit(&mut project)?;
                project.save(&path).map_err(|error| error.to_string())?;
                Ok(project)
            });
        match result {
            Ok(project) => {
                if let Some(open) = &mut self.open {
                    open.project = project;
                    open.modified = modified(&path);
                }
                true
            }
            Err(error) => {
                self.tell(error, false);
                false
            }
        }
    }

    /// Picks up changes made by the `caliper` command or a scan.
    fn reload_if_changed(&mut self) {
        if self.last_file_check.elapsed().as_secs_f32() < 1.5 {
            return;
        }
        self.last_file_check = Instant::now();
        let Some(open) = &mut self.open else {
            return;
        };
        let now = modified(&open.path);
        if now != open.modified
            && let Ok(project) = AssessmentProject::load(&open.path)
        {
            open.project = project;
            open.modified = now;
        }
    }

    fn take_scan_events(&mut self) {
        let Some(scan) = &mut self.scan else {
            return;
        };
        let was_running = scan.is_running();
        let saved = scan.update();
        let finished = was_running && !scan.is_running();
        let failed = scan.failed.clone();
        if let Some(path) = saved {
            let showing_it = self.open.as_ref().is_some_and(|open| open.path == path);
            if showing_it {
                if let Some(open) = &mut self.open
                    && let Ok(project) = AssessmentProject::load(&path)
                {
                    open.project = project;
                    open.modified = modified(&path);
                }
            } else {
                self.open_project(&path);
            }
        }
        if finished {
            match failed {
                Some(error) => self.tell(error, false),
                None => {
                    self.tell("Scan finished. Review the findings below.", true);
                    self.tab = Tab::Findings;
                }
            }
        }
    }

    fn header(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.add_space(4.0);
            ui.label(RichText::new("Caliper").size(19.0).strong().color(theme::TEXT));
            ui.add_space(10.0);
            match &self.open {
                Some(open) => {
                    let name = format!("{} · {}", open.project.client, open.project.name);
                    ui.label(RichText::new(name).color(theme::TEXT))
                        .on_hover_text(open.path.display().to_string());
                }
                None => {
                    ui.label(theme::muted("No project open"));
                }
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.add_space(4.0);
                ui.toggle_value(&mut self.remembered.nerd, "Technical details")
                    .on_hover_text(
                        "Show CVSS vectors, raw requests, headers and other details for developers and auditors.",
                    );
                if self.open.is_some() && ui.button("Close project").clicked() {
                    self.close_project();
                }
                if ui.button("Open project…").clicked() {
                    self.choose_project();
                }
                if ui.add(theme::primary("New scan")).clicked() {
                    self.tab = Tab::Scan;
                }
            });
        });
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            for tab in Tab::ALL {
                let enabled = !tab.needs_project() || self.open.is_some();
                let label = match (tab, &self.open) {
                    (Tab::Findings, Some(open)) => {
                        let count = crate::findings::open_count(&open.project);
                        format!("{} ({count})", tab.name())
                    }
                    _ => tab.name().to_owned(),
                };
                let button = egui::Button::selectable(self.tab == tab, label);
                let response = ui.add_enabled(enabled, button);
                let response = if enabled {
                    response
                } else {
                    response.on_disabled_hover_text("Open a project or run a scan first")
                };
                if response.clicked() {
                    self.tab = tab;
                }
            }
        });
        ui.add_space(2.0);
    }

    fn status_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            let mut stop = false;
            match &self.scan {
                Some(scan) if scan.is_running() => {
                    ui.spinner();
                    ui.label(format!(
                        "{} · {:.0}s · {}",
                        scan.title,
                        scan.elapsed(),
                        scan.status
                    ));
                    if ui.button("Stop").clicked() {
                        stop = true;
                    }
                    if self.tab != Tab::Scan && ui.link("Show progress").clicked() {
                        self.tab = Tab::Scan;
                    }
                }
                _ => {
                    if let Some(message) = &self.message
                        && message.at.elapsed().as_secs() < 12
                    {
                        let color = if message.good {
                            theme::GOOD
                        } else {
                            theme::BAD
                        };
                        ui.label(RichText::new(&message.text).color(color));
                    } else {
                        ui.label(theme::muted(
                            "Only scan what you own or have written permission to test.",
                        ));
                    }
                }
            }
            if stop && let Some(scan) = &mut self.scan {
                scan.stop();
            }
        });
    }
}

pub fn modified(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path)
        .and_then(|meta| meta.modified())
        .ok()
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.take_scan_events();
        self.reload_if_changed();
        self.report.poll(&self.runtime);
        self.settings.poll();
        if self.tab.needs_project() && self.open.is_none() {
            self.tab = Tab::Dashboard;
        }
        let running = self.scan.as_ref().is_some_and(tasks::Scan::is_running);
        if running || self.report.is_busy() || self.settings.is_busy() {
            ui.ctx()
                .request_repaint_after(std::time::Duration::from_millis(250));
        }

        egui::Panel::top("header")
            .frame(
                egui::Frame::new()
                    .fill(theme::BACKGROUND)
                    .inner_margin(egui::Margin::symmetric(12, 10)),
            )
            .show(ui, |ui| self.header(ui));
        egui::Panel::bottom("status")
            .frame(
                egui::Frame::new()
                    .fill(theme::BACKGROUND)
                    .inner_margin(egui::Margin::symmetric(12, 6)),
            )
            .show(ui, |ui| self.status_bar(ui));

        match self.tab {
            Tab::Findings => self.findings_tab(ui),
            Tab::Explorer => self.explorer_tab(ui),
            tab => {
                egui::CentralPanel::default().show(ui, |ui| {
                    egui::ScrollArea::vertical()
                        .auto_shrink(false)
                        .show(ui, |ui| match tab {
                            Tab::Dashboard => self.dashboard_tab(ui),
                            Tab::Scan => self.scan_tab(ui),
                            Tab::Report => self.report_tab(ui),
                            Tab::Settings => self.settings_tab(ui),
                            Tab::Findings | Tab::Explorer => {}
                        });
                });
            }
        }
        self.finding_editor(ui.ctx());
    }

    fn save(&mut self, storage: &mut dyn eframe::Storage) {
        eframe::set_value(storage, STORAGE_KEY, &self.remembered);
    }
}
