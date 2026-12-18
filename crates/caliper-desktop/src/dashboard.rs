//! The Dashboard: where to start, or the open project at a glance.

use caliper_core::cvss::Severity;
use caliper_core::{Asset, Presence, Status};
use caliper_engine::jobs::{Job, RecheckRequest};
use eframe::egui::{self, RichText};

use crate::app::{App, Tab};
use crate::{tasks, theme};

impl App {
    pub fn dashboard_tab(&mut self, ui: &mut egui::Ui) {
        if self.open.is_none() {
            self.welcome(ui);
        } else {
            self.overview(ui);
        }
    }

    fn welcome(&mut self, ui: &mut egui::Ui) {
        ui.add_space(30.0);
        ui.vertical_centered(|ui| {
            ui.label(RichText::new("Caliper").size(34.0).strong().color(theme::TEXT));
            ui.label(theme::muted(
                "Security checks for websites, email domains and office networks, with reports you can hand to a client.",
            ));
        });
        ui.add_space(24.0);
        ui.columns(3, |columns| {
            let steps = [
                ("1. Scan", "Check a website, a domain's email protection, or an office network. Caliper only sends ordinary requests and never tries to break in."),
                ("2. Review", "Each finding is explained in plain language, with its score, what it means for the business and where it was seen. Confirm what is real and dismiss false alarms."),
                ("3. Report", "Export a report for the client as a PDF, a technical one for developers, or a one-page monthly summary for the owner."),
            ];
            for (column, (title, text)) in columns.iter_mut().zip(steps) {
                theme::card(column, |ui| {
                    ui.label(RichText::new(title).size(16.0).strong());
                    ui.label(theme::muted(text));
                });
            }
        });
        ui.add_space(20.0);
        ui.horizontal(|ui| {
            if ui.add(theme::primary("Start a scan")).clicked() {
                self.tab = Tab::Scan;
            }
            if ui.button("Open a project…").clicked() {
                self.choose_project();
            }
        });
        let recent: Vec<_> = self
            .remembered
            .recent
            .iter()
            .filter(|path| path.exists())
            .cloned()
            .collect();
        if !recent.is_empty() {
            ui.add_space(16.0);
            theme::section(ui, "Recent projects", "");
            for path in recent {
                let name = path
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_default();
                ui.horizontal(|ui| {
                    if ui.link(RichText::new(name).size(15.0)).clicked() {
                        self.open_project(&path);
                        if self.open.is_some() {
                            self.tab = Tab::Findings;
                        }
                    }
                    ui.label(theme::muted(
                        path.parent()
                            .map(|p| p.display().to_string())
                            .unwrap_or_default(),
                    ));
                });
            }
        }
    }

    fn overview(&mut self, ui: &mut egui::Ui) {
        let Some(open) = &self.open else {
            return;
        };
        let project = open.project.clone();
        let path = open.path.clone();

        ui.label(
            RichText::new(&project.client)
                .size(24.0)
                .strong()
                .color(theme::TEXT),
        );
        let file = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        ui.label(theme::muted(format!("{} · {file}", project.name)))
            .on_hover_text(path.display().to_string());
        ui.add_space(12.0);

        // Counts of what is still open, by severity.
        let open_findings: Vec<_> = project
            .findings
            .iter()
            .filter(|finding| {
                finding.presence != Presence::Gone && finding.status != Status::Dismissed
            })
            .collect();
        let fixed = project
            .findings
            .iter()
            .filter(|finding| finding.presence == Presence::Gone)
            .count();
        ui.columns(6, |columns| {
            let severities = [
                Severity::Critical,
                Severity::High,
                Severity::Medium,
                Severity::Low,
                Severity::None,
            ];
            for (column, severity) in columns.iter_mut().zip(severities) {
                let count = open_findings
                    .iter()
                    .filter(|finding| finding.severity() == severity)
                    .count();
                tile(
                    column,
                    &count.to_string(),
                    theme::severity_name(severity),
                    theme::severity_color(severity),
                );
            }
            tile(&mut columns[5], &fixed.to_string(), "Fixed", theme::GOOD);
        });
        ui.add_space(12.0);

        if let Some(posture) = project.posture() {
            posture_card(ui, &posture);
            ui.add_space(12.0);
        }

        let review = open_findings
            .iter()
            .filter(|finding| finding.status == Status::Open)
            .count();
        theme::card(ui, |ui| {
            ui.label(RichText::new("Next steps").size(16.0).strong());
            if review > 0 {
                ui.label(format!(
                    "{review} findings are waiting for review. Confirm the real ones and dismiss false alarms; reports leave dismissed findings out."
                ));
            } else if open_findings.is_empty() {
                ui.label("Nothing is open. Export a report, or scan again later to confirm it stays that way.");
            } else {
                ui.label("Every finding is reviewed. Export the report for the client.");
            }
            ui.horizontal(|ui| {
                if ui.add(theme::primary("Review findings")).clicked() {
                    self.tab = Tab::Findings;
                }
                if ui.button("Export a report").clicked() {
                    self.tab = Tab::Report;
                }
            });
        });
        ui.add_space(10.0);

        let chains = project.chains();
        if !chains.is_empty() {
            theme::section(
                ui,
                "Attack chains",
                "Findings that are more dangerous together than apart. Each one goes away when any of its findings is fixed or dismissed.",
            );
            for chain in &chains {
                let severity = chain.severity(&project.findings);
                theme::card(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(&chain.name).size(16.0).strong());
                        theme::badge(
                            ui,
                            theme::severity_name(severity),
                            theme::severity_color(severity),
                        );
                    });
                    theme::prose(ui, &chain.impact, theme::TEXT);
                    ui.horizontal_wrapped(|ui| {
                        for member in chain.members(&project.findings) {
                            let name = crate::findings::title(member, self.remembered.nerd);
                            if ui.link(name).clicked() {
                                self.findings.selected = Some(member.id.clone());
                                self.tab = Tab::Findings;
                            }
                        }
                    });
                });
                ui.add_space(6.0);
            }
            ui.add_space(4.0);
        }

        theme::section(ui, "What was checked", "");
        egui::Grid::new("assets")
            .striped(true)
            .num_columns(4)
            .spacing([18.0, 6.0])
            .show(ui, |ui| {
                for header in ["", "Last scan", "Authorized by", "Scans"] {
                    ui.label(RichText::new(header).color(theme::MUTED).strong());
                }
                ui.end_row();
                for asset in project.assets() {
                    let kind = match asset {
                        Asset::Website(_) => "Website",
                        Asset::Domain(_) => "Domain",
                        Asset::Network(_) => "Network",
                    };
                    ui.horizontal(|ui| {
                        theme::tag(ui, kind, theme::MUTED);
                        ui.label(asset.name());
                    });
                    ui.label(
                        asset
                            .last_scan()
                            .map(|at| {
                                at.with_timezone(&chrono::Local)
                                    .format("%d %b %Y, %H:%M")
                                    .to_string()
                            })
                            .unwrap_or_else(|| "never".to_owned()),
                    );
                    ui.label(&asset.authorization().confirmed_by);
                    ui.label(asset.history().len().to_string());
                    ui.end_row();
                }
            });

        let warnings: Vec<(String, String)> = project
            .assets()
            .flat_map(|asset| {
                let name = asset.name();
                asset
                    .coverage_warnings()
                    .iter()
                    .map(move |warning| (name.clone(), warning.clone()))
            })
            .collect();
        if !warnings.is_empty() {
            ui.add_space(10.0);
            theme::section(
                ui,
                "What the scans didn't examine",
                "These are also listed in the report.",
            );
            for (asset, warning) in warnings {
                ui.label(RichText::new(format!("{asset}: {warning}")).color(theme::WARN));
            }
        }

        let has_versions = project
            .websites
            .iter()
            .flat_map(|website| website.scan.iter().flat_map(|scan| &scan.software))
            .any(|software| software.version.is_some());
        if has_versions && caliper_engine::wordpress_data::status().is_none() {
            ui.add_space(10.0);
            theme::card(ui, |ui| {
                ui.label(
                    RichText::new("WordPress versions weren't checked for known vulnerabilities")
                        .color(theme::WARN)
                        .strong(),
                );
                ui.label(theme::muted(
                    "The site runs WordPress software, but the vulnerability data isn't installed. Install it in Settings with a free Wordfence key, then recheck.",
                ));
                if ui.button("Open Settings").clicked() {
                    self.tab = Tab::Settings;
                }
            });
        }

        ui.add_space(14.0);
        self.recheck_card(ui);
    }

    fn recheck_card(&mut self, ui: &mut egui::Ui) {
        let running = self.scan.as_ref().is_some_and(tasks::Scan::is_running);
        theme::card(ui, |ui| {
            ui.label(RichText::new("Recheck after fixes").size(16.0).strong());
            ui.label(theme::muted(
                "Looks again only where the open findings were seen, which takes seconds. New problems wait for the next full scan.",
            ));
            ui.horizontal(|ui| {
                ui.label("Authorized by");
                ui.add(
                    egui::TextEdit::singleline(&mut self.scan_form.authorized_by)
                        .hint_text("Name of the owner who gave permission")
                        .desired_width(260.0),
                );
                if ui
                    .add_enabled(!running, egui::Button::new("Recheck"))
                    .clicked()
                {
                    self.start_recheck(ui.ctx());
                }
            });
        });
    }

    fn start_recheck(&mut self, ctx: &egui::Context) {
        let Some(open) = &self.open else {
            return;
        };
        let request = RecheckRequest {
            authorized_by: self.scan_form.authorized_by.trim().to_owned(),
            auth_ref: None,
            credentials: None,
        };
        match request.prepare(&open.project) {
            Ok(job) => {
                let path = open.path.clone();
                let jobs = vec![Job::Recheck(job)];
                let plan: tasks::Plan = Box::pin(async move { Ok(jobs) });
                self.scan_form.authorized_by.clear();
                self.scan = Some(tasks::Scan::start(
                    &self.runtime,
                    ctx,
                    "Recheck".to_owned(),
                    plan,
                    path,
                ));
                self.tell("Rechecking the open findings", true);
            }
            Err(error) => self.tell(error.to_string(), false),
        }
    }
}

/// The posture score, its grade and a bar for each pillar.
fn posture_card(ui: &mut egui::Ui, posture: &caliper_core::Posture) {
    let colour = |score: u8| match score {
        90.. => theme::GOOD,
        70..=89 => theme::ACCENT,
        60..=69 => theme::WARN,
        _ => theme::BAD,
    };
    theme::card(ui, |ui| {
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.set_width(170.0);
                ui.label(theme::muted("SECURITY POSTURE"));
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(posture.grade.label())
                            .size(44.0)
                            .strong()
                            .color(colour(posture.score)),
                    );
                    ui.vertical(|ui| {
                        ui.add_space(8.0);
                        ui.label(
                            RichText::new(format!("{}/100", posture.score))
                                .size(20.0)
                                .strong(),
                        );
                        ui.label(theme::muted(posture.grade.meaning()));
                    });
                });
            });
            ui.vertical(|ui| {
                for pillar in &posture.pillars {
                    ui.horizontal(|ui| {
                        ui.add_sized(
                            [180.0, 18.0],
                            egui::Label::new(
                                RichText::new(pillar.pillar.name()).color(theme::TEXT),
                            ),
                        );
                        match pillar.score {
                            Some(score) => {
                                ui.add(
                                    egui::ProgressBar::new(f32::from(score) / 100.0)
                                        .desired_width(220.0)
                                        .fill(colour(score)),
                                );
                                ui.label(RichText::new(score.to_string()).strong());
                            }
                            None => {
                                ui.label(theme::muted("Not assessed"));
                            }
                        }
                    });
                }
            });
        });
        if let Some(cap) = &posture.cap {
            ui.label(RichText::new(cap.reason()).color(theme::BAD).strong());
        }
    });
}

fn tile(ui: &mut egui::Ui, number: &str, label: &str, color: egui::Color32) {
    theme::card(ui, |ui| {
        ui.label(RichText::new(number).size(26.0).strong().color(color));
        ui.label(theme::muted(label));
    });
}
