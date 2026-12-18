//! The New scan tab: what to scan, who allowed it, and its progress.

use std::path::PathBuf;

use caliper_engine::audit::{AuditRequest, plan};
use caliper_engine::jobs::{Job, NetworkRequest, ReconRequest};
use caliper_engine::scan::{ScanRequest, file_name, parse_address, project_file_name};
use eframe::egui::{self, RichText};

use crate::app::App;
use crate::tasks::{self, LineKind};
use crate::theme;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The website, its domain's email protection and DNS, and optionally
    /// its server's ports.
    Audit,
    Website,
    Domain,
    Network,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Self::Audit => "Full audit",
            Self::Website => "Website",
            Self::Domain => "Email and domain",
            Self::Network => "Office network",
        }
    }

    fn explanation(self) -> &'static str {
        match self {
            Self::Audit => {
                "Crawls the website and checks how it is set up, looks for files left public by mistake and outdated WordPress software, and checks whether email can be faked in the domain's name."
            }
            Self::Website => {
                "Crawls the website and checks how it is set up, including exposed files and WordPress plugins."
            }
            Self::Domain => {
                "Looks up the domain's public DNS records to see whether email can be faked in its name. Nothing is sent to the domain's own servers."
            }
            Self::Network => {
                "Connects to common ports on each address of a private network, or on one public address, and reads what answers. Nothing is logged in to."
            }
        }
    }

    fn placeholder(self) -> &'static str {
        match self {
            Self::Audit | Self::Website => "https://example.com",
            Self::Domain => "example.com",
            Self::Network => "192.168.1.0/24 or one address",
        }
    }
}

pub struct ScanForm {
    pub kind: Kind,
    pub target: String,
    /// Never filled in for the user, and never remembered.
    pub authorized_by: String,
    pub reference: String,
    pub client: String,
    pub add_to_open: bool,
    pub ports: bool,
    pub subdomains: bool,
    pub max_pages: u32,
    pub max_depth: usize,
    pub delay_ms: u64,
    pub scripts: bool,
    pub file_checks: bool,
    pub wordpress_lookup: bool,
    pub api_checks: bool,
    pub deep: bool,
    pub check_takeovers: bool,
    pub include_subdomains: bool,
    pub lookalikes: bool,
    pub save_as: Option<PathBuf>,
    pub error: Option<String>,
    pub follow_log: bool,
}

impl Default for ScanForm {
    fn default() -> Self {
        Self {
            kind: Kind::Audit,
            target: String::new(),
            authorized_by: String::new(),
            reference: String::new(),
            client: String::new(),
            add_to_open: false,
            ports: false,
            subdomains: true,
            max_pages: 50,
            max_depth: 3,
            delay_ms: 250,
            scripts: true,
            file_checks: true,
            wordpress_lookup: true,
            api_checks: true,
            deep: false,
            check_takeovers: false,
            include_subdomains: false,
            lookalikes: false,
            save_as: None,
            error: None,
            follow_log: true,
        }
    }
}

/// What a domain check may do beyond asking DNS about the domain.
fn domain_reach(ui: &mut egui::Ui, form: &mut ScanForm) {
    ui.checkbox(
        &mut form.check_takeovers,
        "Visit subdomains that point to hosting services, to confirm takeovers",
    )
    .on_hover_text("One request each to subdomains whose alias points to a service such as GitHub Pages or Heroku, to see whether the service still holds them.");
    ui.checkbox(
        &mut form.include_subdomains,
        "Visit every subdomain found, and read its certificate",
    )
    .on_hover_text("One request to each of up to 50 subdomains, to find forgotten test, old and admin sites. Only with permission for all of the domain's subdomains.");
    ui.checkbox(
        &mut form.lookalikes,
        "Look for registered domains that look like this one",
    )
    .on_hover_text("Asks DNS about up to 40 names such as examp1e.com. They are never visited.");
}

fn not_blank(text: &str) -> Option<String> {
    let text = text.trim();
    (!text.is_empty()).then(|| text.to_owned())
}

impl ScanForm {
    fn website(&self) -> ScanRequest {
        ScanRequest {
            url: self.target.trim().to_owned(),
            authorized_by: self.authorized_by.trim().to_owned(),
            auth_ref: not_blank(&self.reference),
            client: not_blank(&self.client),
            name: None,
            extra_origins: Vec::new(),
            max_pages: self.max_pages,
            max_depth: self.max_depth,
            delay_ms: self.delay_ms,
            fetch_scripts: self.scripts,
            probe_files: self.file_checks,
            wordpress_lookup: self.wordpress_lookup,
            api_checks: self.api_checks,
            deep: self.deep,
            concurrency: caliper_crawler::DEFAULT_CONCURRENCY,
            add_to_project: self.add_to_open,
            credentials: None,
        }
    }

    /// The project file a new scan of this target would use.
    fn default_file(&self) -> Option<PathBuf> {
        let target = self.target.trim();
        if target.is_empty() {
            return None;
        }
        match self.kind {
            Kind::Audit | Kind::Website => parse_address(target)
                .ok()
                .map(|url| project_file_name(&url)),
            Kind::Domain => Some(file_name(target)),
            Kind::Network => Some(file_name(
                not_blank(&self.client).as_deref().unwrap_or(target),
            )),
        }
    }

    /// Checks the form, and returns the work and where it goes.
    fn prepare(
        &self,
        app_dir: PathBuf,
        open: Option<PathBuf>,
    ) -> Result<(tasks::Plan, PathBuf), String> {
        if self.target.trim().is_empty() {
            return Err("Enter what to scan.".to_owned());
        }
        if self.authorized_by.trim().is_empty() {
            return Err(
                "Enter the name of the person who gave written permission for this scan."
                    .to_owned(),
            );
        }
        let path = match (&open, self.add_to_open) {
            (Some(open), true) => open.clone(),
            _ => match &self.save_as {
                Some(path) => path.clone(),
                None => app_dir.join(self.default_file().ok_or("Enter what to scan.")?),
            },
        };
        let add = self.add_to_open && open.is_some();
        let plan: tasks::Plan = match self.kind {
            Kind::Audit => {
                let request = AuditRequest {
                    website: ScanRequest {
                        add_to_project: add,
                        ..self.website()
                    },
                    domain: true,
                    subdomains: self.subdomains,
                    check_takeovers: self.check_takeovers,
                    include_subdomains: self.include_subdomains,
                    lookalikes: self.lookalikes,
                    server_ports: self.ports,
                    network: None,
                };
                Box::pin(async move { plan(request).await.map_err(|error| error.to_string()) })
            }
            Kind::Website => {
                let request = ScanRequest {
                    add_to_project: add,
                    ..self.website()
                };
                let job = request.prepare().map_err(|error| error.to_string())?;
                let jobs = vec![Job::Website(Box::new(job))];
                Box::pin(async move { Ok(jobs) })
            }
            Kind::Domain => {
                let request = ReconRequest {
                    domain: self.target.trim().to_owned(),
                    subdomains: self.subdomains,
                    check_takeovers: self.check_takeovers,
                    include_subdomains: self.include_subdomains,
                    lookalikes: self.lookalikes,
                    authorized_by: self.authorized_by.trim().to_owned(),
                    auth_ref: not_blank(&self.reference),
                    client: not_blank(&self.client),
                    add_to_project: add,
                    ..ReconRequest::default()
                };
                let job = request.prepare().map_err(|error| error.to_string())?;
                let jobs = vec![Job::Domain(job)];
                Box::pin(async move { Ok(jobs) })
            }
            Kind::Network => {
                let request = NetworkRequest {
                    range: self.target.trim().to_owned(),
                    authorized_by: self.authorized_by.trim().to_owned(),
                    auth_ref: not_blank(&self.reference),
                    client: not_blank(&self.client),
                    name: None,
                    add_to_project: add,
                };
                let job = request.prepare().map_err(|error| error.to_string())?;
                let jobs = vec![Job::Network(job)];
                Box::pin(async move { Ok(jobs) })
            }
        };
        Ok((plan, path))
    }
}

impl App {
    pub fn scan_tab(&mut self, ui: &mut egui::Ui) {
        let running = self.scan.as_ref().is_some_and(tasks::Scan::is_running);
        ui.columns(2, |columns| {
            theme::column(&mut columns[0], |ui| self.scan_settings(ui, running));
            theme::column(&mut columns[1], |ui| self.scan_progress(ui));
        });
    }

    fn scan_settings(&mut self, ui: &mut egui::Ui, running: bool) {
        let projects_dir = self.projects_dir();
        let open_path = self.open.as_ref().map(|open| open.path.clone());
        let open_name = self
            .open
            .as_ref()
            .map(|open| open.project.client.clone())
            .unwrap_or_default();
        let form = &mut self.scan_form;
        theme::section(ui, "What to scan", "");
        ui.horizontal_wrapped(|ui| {
            for kind in [Kind::Audit, Kind::Website, Kind::Domain, Kind::Network] {
                if ui
                    .add(egui::Button::selectable(form.kind == kind, kind.name()))
                    .clicked()
                {
                    form.kind = kind;
                    form.save_as = None;
                }
            }
        });
        ui.label(theme::muted(form.kind.explanation()));
        ui.add_space(6.0);

        egui::Grid::new("scan-form")
            .num_columns(2)
            .spacing([12.0, 10.0])
            .show(ui, |ui| {
                ui.label("Address");
                ui.add(
                    egui::TextEdit::singleline(&mut form.target)
                        .hint_text(form.kind.placeholder())
                        .desired_width(f32::INFINITY),
                );
                ui.end_row();

                ui.label("Authorized by").on_hover_text(
                    "Who gave written permission for this scan. It is recorded in the project and printed in the report.",
                );
                ui.add(
                    egui::TextEdit::singleline(&mut form.authorized_by)
                        .hint_text("Name of the owner who gave written permission")
                        .desired_width(f32::INFINITY),
                );
                ui.end_row();

                ui.label("Reference");
                ui.add(
                    egui::TextEdit::singleline(&mut form.reference)
                        .hint_text("Optional: where the permission is written, such as a signed letter")
                        .desired_width(f32::INFINITY),
                );
                ui.end_row();

                ui.label("Client");
                ui.add(
                    egui::TextEdit::singleline(&mut form.client)
                        .hint_text("Optional: the client's name, for a new project")
                        .desired_width(f32::INFINITY),
                );
                ui.end_row();
            });
        ui.add_space(6.0);

        match form.kind {
            Kind::Audit => {
                ui.checkbox(
                    &mut form.subdomains,
                    "Look for subdomains in public certificate logs",
                );
                ui.checkbox(&mut form.ports, "Also check the open ports of the website's server")
                    .on_hover_text("Connects to common ports on the address the website runs on. Only do this if the client owns that server, not shared hosting.");
                domain_reach(ui, form);
            }
            Kind::Domain => {
                ui.checkbox(
                    &mut form.subdomains,
                    "Look for subdomains in public certificate logs",
                );
                domain_reach(ui, form);
            }
            _ => {}
        }
        if let Some(path) = &open_path {
            ui.checkbox(
                &mut form.add_to_open,
                format!("Add the results to the open project ({open_name})"),
            )
            .on_hover_text(format!(
                "Only for the same client. Saves to {}",
                path.display()
            ));
        } else {
            form.add_to_open = false;
        }

        if matches!(form.kind, Kind::Audit | Kind::Website) {
            egui::CollapsingHeader::new("Options")
                .id_salt("scan-options")
                .show(ui, |ui| {
                    egui::Grid::new("scan-limits")
                        .num_columns(2)
                        .spacing([12.0, 8.0])
                        .show(ui, |ui| {
                            ui.label("Pages, at most");
                            ui.add(egui::DragValue::new(&mut form.max_pages).range(1..=10_000));
                            ui.end_row();
                            ui.label("Links to follow from the first page");
                            ui.add(egui::DragValue::new(&mut form.max_depth).range(0..=100));
                            ui.end_row();
                            ui.label("Pause between requests");
                            ui.add(
                                egui::DragValue::new(&mut form.delay_ms)
                                    .range(0..=60_000)
                                    .suffix(" ms"),
                            );
                            ui.end_row();
                        });
                    ui.checkbox(&mut form.scripts, "Read the site's JavaScript files for keys and old libraries");
                    ui.checkbox(&mut form.file_checks, "Look for files left public by mistake, such as /.env and backups")
                        .on_hover_text("About 20 ordinary requests for a fixed list of addresses. Nothing is changed or submitted.");
                    ui.checkbox(&mut form.wordpress_lookup, "Ask the WordPress directory for the newest plugin versions")
                        .on_hover_text("Sends only plugin and theme names to api.wordpress.org, never the site's address.");
                    ui.checkbox(&mut form.api_checks, "Ask the site's API and cloud storage one read-only question each")
                        .on_hover_text("GraphQL endpoints and API descriptions the site's code names, and cloud storage it refers to, such as S3 buckets and Firebase databases. Nothing is changed or downloaded beyond a few names.");
                    ui.checkbox(&mut form.deep, "Also open up to 5 pages in the browser (slower)")
                        .on_hover_text("Uses the installed Edge or Chrome to see links, scripts and forms that the pages' own scripts add. Without a browser, the scan carries on with the HTML alone.");
                });
        }

        if !form.add_to_open {
            let path = form
                .save_as
                .clone()
                .or_else(|| form.default_file().map(|file| projects_dir.join(file)));
            ui.horizontal(|ui| {
                ui.label(theme::muted("Saves to"));
                match &path {
                    Some(path) => {
                        let name = path
                            .file_name()
                            .map(|name| name.to_string_lossy().into_owned())
                            .unwrap_or_default();
                        let folder = path
                            .parent()
                            .and_then(|folder| folder.file_name())
                            .map(|folder| folder.to_string_lossy().into_owned())
                            .unwrap_or_default();
                        ui.label(theme::muted(format!("{name} in the {folder} folder")))
                            .on_hover_text(path.display().to_string())
                    }
                    None => ui.label(theme::muted("a project named after the address")),
                };
                if ui.small_button("Change…").clicked()
                    && let Some(chosen) = rfd::FileDialog::new()
                        .set_title("Save the project as")
                        .add_filter("Caliper project", &["json"])
                        .set_directory(&projects_dir)
                        .set_file_name(
                            path.as_ref()
                                .and_then(|path| path.file_name())
                                .map(|name| name.to_string_lossy().into_owned())
                                .unwrap_or_else(|| "project.caliper.json".to_owned()),
                        )
                        .save_file()
                {
                    form.save_as = Some(chosen);
                }
            });
        }

        ui.add_space(8.0);
        egui::Frame::new()
            .fill(theme::CARD)
            .corner_radius(egui::CornerRadius::same(6))
            .inner_margin(egui::Margin::same(10))
            .show(ui, |ui| {
                ui.label(
                    RichText::new("Only scan what you own or have written permission to test.")
                        .color(theme::WARN),
                );
                ui.label(theme::muted(
                    "Caliper sends ordinary, low-volume requests and never tries to break in. Scanning without permission may still be illegal.",
                ));
            });
        ui.add_space(8.0);

        if let Some(error) = &form.error {
            ui.label(RichText::new(error).color(theme::BAD));
        }
        let start = ui.add_enabled(!running, theme::primary("Start scan"));
        if start.clicked() {
            let open = open_path.clone();
            match form.prepare(projects_dir.clone(), open) {
                Ok((plan, path)) => {
                    form.error = None;
                    if let Some(folder) = path.parent()
                        && let Err(error) = std::fs::create_dir_all(folder)
                    {
                        form.error =
                            Some(format!("Could not create {}: {error}", folder.display()));
                        return;
                    }
                    let title = format!("{} of {}", form.kind.name(), form.target.trim());
                    // The name is asked for again for each scan.
                    form.authorized_by.clear();
                    form.save_as = None;
                    let scan = tasks::Scan::start(&self.runtime, ui.ctx(), title, plan, path);
                    self.scan = Some(scan);
                }
                Err(error) => form.error = Some(error),
            }
        }
    }

    fn scan_progress(&mut self, ui: &mut egui::Ui) {
        let Some(scan) = &mut self.scan else {
            theme::section(ui, "Progress", "");
            theme::card(ui, |ui| {
                ui.label(theme::muted(
                    "Each request appears here while the scan runs. A website of 50 pages takes about a minute.",
                ));
            });
            return;
        };
        theme::section(ui, &scan.title, "");
        theme::card(ui, |ui| {
            ui.horizontal(|ui| {
                if scan.is_running() {
                    ui.spinner();
                }
                ui.label(RichText::new(&scan.status).strong());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(theme::muted(format!("{:.0} s", scan.elapsed())));
                });
            });
            let mut counts = Vec::new();
            if scan.pages > 0 {
                counts.push(format!("{} pages", scan.pages));
            }
            if scan.scripts > 0 {
                counts.push(format!("{} scripts", scan.scripts));
            }
            if scan.addresses.1 > 0 {
                counts.push(format!(
                    "{} of {} addresses, {} devices",
                    scan.addresses.0, scan.addresses.1, scan.devices
                ));
            }
            if !counts.is_empty() {
                ui.label(theme::muted(counts.join(" · ")));
            }
            if let Some(error) = &scan.failed {
                ui.label(RichText::new(error).color(theme::BAD));
            }
            if scan.is_running() {
                if ui.button("Stop scan").clicked() {
                    scan.stop();
                }
            } else if scan.saved.is_some() && scan.failed.is_none() {
                ui.label(
                    RichText::new("Done. The findings are in the Findings tab.").color(theme::GOOD),
                );
            }
        });
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.label(RichText::new("Activity").strong());
            ui.checkbox(&mut self.scan_form.follow_log, "Follow");
        });
        let follow = self.scan_form.follow_log;
        let Some(scan) = &self.scan else {
            return;
        };
        egui::Frame::new()
            .fill(theme::BACKGROUND)
            .corner_radius(egui::CornerRadius::same(6))
            .inner_margin(egui::Margin::same(8))
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("scan-log")
                    .max_height(460.0)
                    .auto_shrink([false, false])
                    .stick_to_bottom(follow)
                    .show_rows(ui, 18.0, scan.log.len(), |ui, rows| {
                        for line in &scan.log[rows] {
                            let color = match line.kind {
                                LineKind::Step => theme::TEXT,
                                LineKind::Request => theme::MUTED,
                                LineKind::Problem => theme::WARN,
                                LineKind::Done => theme::GOOD,
                            };
                            ui.label(
                                RichText::new(format!("{:>6.1}s  {}", line.at, line.text))
                                    .monospace()
                                    .color(color),
                            );
                        }
                    });
            });
    }
}
