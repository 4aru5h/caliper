//! Settings: where projects go, and the vulnerability data findings are matched against.

use std::path::PathBuf;

use caliper_engine::kev_data;
use caliper_engine::wordpress_data::{self, Installed, KEY_PAGE};
use eframe::egui::{self, RichText};

use crate::app::App;
use crate::tasks::Pending;
use crate::theme;

#[derive(Default)]
pub struct SettingsView {
    /// Typed in for one download, never saved.
    key: String,
    pending: Option<Pending<Result<Installed, String>>>,
    result: Option<Result<Installed, String>>,
    kev_pending: Option<Pending<Result<kev_data::Installed, String>>>,
    kev_result: Option<Result<kev_data::Installed, String>>,
}

impl SettingsView {
    pub fn is_busy(&self) -> bool {
        self.pending.is_some() || self.kev_pending.is_some()
    }

    pub fn poll(&mut self) {
        if let Some(result) = self.pending.as_ref().and_then(Pending::poll) {
            self.result = Some(result);
            self.pending = None;
            self.key.clear();
        }
        if let Some(result) = self.kev_pending.as_ref().and_then(Pending::poll) {
            self.kev_result = Some(result);
            self.kev_pending = None;
        }
    }
}

impl App {
    pub fn settings_tab(&mut self, ui: &mut egui::Ui) {
        theme::section(
            ui,
            "Projects",
            "New scans are saved here, unless you choose another file.",
        );
        let dir = self.projects_dir();
        ui.horizontal(|ui| {
            ui.label(RichText::new(dir.display().to_string()).monospace());
            if ui.button("Change…").clicked()
                && let Some(chosen) = rfd::FileDialog::new().set_directory(&dir).pick_folder()
            {
                self.remembered.projects_dir = Some(chosen);
            }
            if ui.button("Show").clicked() {
                let _ = std::fs::create_dir_all(&dir);
                let _ = open::that_detached(&dir);
            }
        });
        ui.add_space(14.0);

        theme::section(
            ui,
            "WordPress vulnerability data",
            "Caliper matches the WordPress, plugin and theme versions it finds against Wordfence Intelligence's list of published vulnerabilities.",
        );
        theme::card(ui, |ui| {
            match wordpress_data::status() {
                Some(installed) => {
                    let when = installed
                        .updated
                        .map(|at| {
                            at.with_timezone(&chrono::Local)
                                .format("%d %b %Y")
                                .to_string()
                        })
                        .unwrap_or_else(|| "an unknown date".to_owned());
                    ui.label(
                        RichText::new(format!(
                            "Installed: {} in {}, updated {when}.",
                            theme::count(installed.advisories, "vulnerability", "vulnerabilities"),
                            theme::count(
                                installed.software,
                                "plugin, theme or WordPress version",
                                "plugins, themes and WordPress versions"
                            ),
                        ))
                        .color(theme::GOOD),
                    );
                    ui.label(theme::muted(
                        "Update it every week or two; new vulnerabilities are published daily.",
                    ));
                }
                None => {
                    ui.label(RichText::new("Not installed. WordPress software is still recognized and checked for updates, but not for known vulnerabilities.").color(theme::WARN));
                }
            }
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.label("Wordfence API key");
                ui.add(
                    egui::TextEdit::singleline(&mut self.settings.key)
                        .password(true)
                        .hint_text("Paste your key")
                        .desired_width(320.0),
                );
            });
            ui.horizontal(|ui| {
                ui.label(theme::muted(
                    "The key is free. It is used for this download and not stored.",
                ));
                ui.hyperlink_to("Get a key", KEY_PAGE);
            });
            let busy = self.settings.pending.is_some();
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(
                        !busy && !self.settings.key.trim().is_empty(),
                        theme::primary("Download"),
                    )
                    .clicked()
                {
                    let key = self.settings.key.clone();
                    self.settings.pending =
                        Some(Pending::future(&self.runtime, ui.ctx(), async move {
                            wordpress_data::download(&key)
                                .await
                                .map_err(|error| error.to_string())
                        }));
                    self.settings.result = None;
                }
                if ui
                    .add_enabled(!busy, egui::Button::new("Import a file…"))
                    .on_hover_text("A feed you downloaded from Wordfence some other way")
                    .clicked()
                    && let Some(path) = rfd::FileDialog::new()
                        .add_filter("JSON", &["json"])
                        .pick_file()
                {
                    let path: PathBuf = path;
                    self.settings.pending =
                        Some(Pending::blocking(&self.runtime, ui.ctx(), move || {
                            wordpress_data::import(&path).map_err(|error| error.to_string())
                        }));
                    self.settings.result = None;
                }
                if busy {
                    ui.spinner();
                    ui.label("Downloading and installing… this can take a minute.");
                }
            });
            match &self.settings.result {
                Some(Ok(installed)) => {
                    ui.label(
                        RichText::new(format!(
                            "Installed {}. Recheck or scan again to use them.",
                            theme::count(installed.advisories, "vulnerability", "vulnerabilities")
                        ))
                        .color(theme::GOOD),
                    );
                }
                Some(Err(error)) => {
                    ui.label(RichText::new(error).color(theme::BAD));
                }
                None => {}
            }
        });
        ui.add_space(14.0);

        theme::section(
            ui,
            "Exploited vulnerabilities",
            "CISA's Known Exploited Vulnerabilities catalog lists the CVEs used in real attacks. Findings with one of them are marked as actively exploited. It is public and needs no key.",
        );
        theme::card(ui, |ui| {
            match kev_data::status() {
                Some(installed) => {
                    let when = installed
                        .updated
                        .map(|at| {
                            at.with_timezone(&chrono::Local)
                                .format("%-d %b %Y")
                                .to_string()
                        })
                        .unwrap_or_else(|| "an unknown date".to_owned());
                    ui.label(format!(
                        "Installed: {}, updated {when}.",
                        theme::count(
                            installed.vulnerabilities,
                            "vulnerability",
                            "vulnerabilities"
                        )
                    ));
                }
                None => {
                    ui.label(
                        RichText::new("Not installed. CVEs in findings aren't checked against it.")
                            .color(theme::WARN),
                    );
                }
            }
            let busy = self.settings.kev_pending.is_some();
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(!busy, theme::primary("Download from CISA"))
                    .clicked()
                {
                    self.settings.kev_pending =
                        Some(Pending::future(&self.runtime, ui.ctx(), async move {
                            kev_data::download()
                                .await
                                .map_err(|error| error.to_string())
                        }));
                    self.settings.kev_result = None;
                }
                if ui
                    .add_enabled(!busy, egui::Button::new("Import a file…"))
                    .on_hover_text(
                        "known_exploited_vulnerabilities.json, downloaded some other way",
                    )
                    .clicked()
                    && let Some(path) = rfd::FileDialog::new()
                        .add_filter("JSON", &["json"])
                        .pick_file()
                {
                    let path: PathBuf = path;
                    self.settings.kev_pending =
                        Some(Pending::blocking(&self.runtime, ui.ctx(), move || {
                            kev_data::import(&path).map_err(|error| error.to_string())
                        }));
                    self.settings.kev_result = None;
                }
                if busy {
                    ui.spinner();
                }
            });
            match &self.settings.kev_result {
                Some(Ok(installed)) => {
                    ui.label(
                        RichText::new(format!(
                            "Installed {}. Recheck or scan again to mark findings.",
                            theme::count(
                                installed.vulnerabilities,
                                "vulnerability",
                                "vulnerabilities"
                            )
                        ))
                        .color(theme::GOOD),
                    );
                }
                Some(Err(error)) => {
                    ui.label(RichText::new(error).color(theme::BAD));
                }
                None => {}
            }
        });
        ui.add_space(14.0);

        theme::section(ui, "About", "");
        ui.label(format!("Caliper {}", env!("CARGO_PKG_VERSION")));
        ui.label(theme::muted(
            "Caliper sends ordinary, low-volume requests to systems you are authorized to test. It never sends attack payloads, guesses passwords or tries to break in, so some problems, such as unsafe file uploads, need testing by hand. Add what you verify with \"+ Add finding\".",
        ));
        ui.label(
            RichText::new("Only scan what you own or have written permission to test.")
                .color(theme::WARN),
        );
    }
}
