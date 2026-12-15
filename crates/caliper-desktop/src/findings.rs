//! The Findings tab: a table to sort through, and the selected finding in
//! plain language, with what to do about it.

use std::cmp::Reverse;

use caliper_core::advice::{fixes, plain};
use caliper_core::cvss::Severity;
use caliper_core::{AssessmentProject, Finding, Location, Presence, Source, Status};
use caliper_engine::manual::{self, FindingText};
use eframe::egui::{self, RichText};
use egui_extras::{Column, TableBuilder};

use crate::app::App;
use crate::theme;

#[derive(Default)]
pub struct FindingsView {
    pub selected: Option<String>,
    pub search: String,
    /// The lowest severity to show.
    pub at_least: Option<Severity>,
    pub show_dismissed: bool,
    pub show_fixed: bool,
    pub fix_stack: usize,
    pub editor: Option<Editor>,
    pub confirm_delete: Option<String>,
}

/// The form for adding or editing a finding.
pub struct Editor {
    /// `None` when adding.
    pub id: Option<String>,
    pub text: FindingText,
    pub references: String,
    pub cwe: String,
    pub error: Option<String>,
}

/// Findings still to deal with: not fixed and not dismissed.
pub fn open_count(project: &AssessmentProject) -> usize {
    project
        .findings
        .iter()
        .filter(|finding| finding.presence != Presence::Gone && finding.status != Status::Dismissed)
        .count()
}

/// What a finding is called for the reader: in plain language, unless
/// technical details are on or the auditor wrote it.
pub fn title(finding: &Finding, nerd: bool) -> String {
    match plain(finding) {
        Some(plain) if !nerd => plain.title.to_owned(),
        _ => finding.title.clone(),
    }
}

fn asset_name(finding: &Finding) -> String {
    match finding.asset.as_deref() {
        Some(asset) => asset
            .strip_prefix("dns:")
            .or_else(|| asset.strip_prefix("net:"))
            .unwrap_or(asset)
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .to_owned(),
        None => "Added by hand".to_owned(),
    }
}

impl App {
    fn visible_findings(&self) -> Vec<Finding> {
        let Some(open) = &self.open else {
            return Vec::new();
        };
        let view = &self.findings;
        let search = view.search.trim().to_lowercase();
        let nerd = self.remembered.nerd;
        let mut list: Vec<Finding> = open
            .project
            .findings
            .iter()
            .filter(|finding| view.show_fixed || finding.presence != Presence::Gone)
            .filter(|finding| view.show_dismissed || finding.status != Status::Dismissed)
            .filter(|finding| {
                view.at_least
                    .is_none_or(|least| finding.severity() >= least)
            })
            .filter(|finding| {
                search.is_empty()
                    || title(finding, nerd).to_lowercase().contains(&search)
                    || finding.title.to_lowercase().contains(&search)
                    || asset_name(finding).to_lowercase().contains(&search)
                    || finding.id.to_lowercase().contains(&search)
            })
            .cloned()
            .collect();
        list.sort_by_key(|finding| (Reverse(finding.score()), finding.id.clone()));
        list
    }

    pub fn findings_tab(&mut self, ui: &mut egui::Ui) {
        let list = self.visible_findings();
        if self
            .findings
            .selected
            .as_ref()
            .is_none_or(|id| !list.iter().any(|finding| finding.id == *id))
        {
            self.findings.selected = list.first().map(|finding| finding.id.clone());
        }

        egui::Panel::right("finding-detail")
            .resizable(true)
            .default_size(520.0)
            .min_size(360.0)
            .frame(
                egui::Frame::new()
                    .fill(theme::PANEL)
                    .inner_margin(egui::Margin::same(16)),
            )
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("finding-detail-scroll")
                    .auto_shrink(false)
                    .show(ui, |ui| self.finding_detail(ui));
            });

        egui::CentralPanel::default().show(ui, |ui| {
            self.findings_filters(ui);
            ui.add_space(4.0);
            self.findings_table(ui, &list);
        });
    }

    fn findings_filters(&mut self, ui: &mut egui::Ui) {
        let view = &mut self.findings;
        ui.horizontal_wrapped(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut view.search)
                    .hint_text("Search findings")
                    .desired_width(200.0),
            );
            let label = match view.at_least {
                None => "All severities".to_owned(),
                Some(Severity::None) => "All severities".to_owned(),
                Some(severity) => format!("{} and above", theme::severity_name(severity)),
            };
            egui::ComboBox::from_id_salt("severity-filter")
                .selected_text(label)
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut view.at_least, None, "All severities");
                    for severity in [Severity::Critical, Severity::High, Severity::Medium, Severity::Low] {
                        let text = format!("{} and above", theme::severity_name(severity));
                        ui.selectable_value(&mut view.at_least, Some(severity), text);
                    }
                });
            ui.checkbox(&mut view.show_dismissed, "Dismissed");
            ui.checkbox(&mut view.show_fixed, "Fixed");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .button("+ Add finding")
                    .on_hover_text("Record something you verified by hand, such as a file upload that accepts scripts.")
                    .clicked()
                {
                    view.editor = Some(Editor {
                        id: None,
                        text: FindingText::default(),
                        references: String::new(),
                        cwe: String::new(),
                        error: None,
                    });
                }
            });
        });
    }

    fn findings_table(&mut self, ui: &mut egui::Ui, list: &[Finding]) {
        if list.is_empty() {
            ui.add_space(30.0);
            ui.vertical_centered(|ui| {
                ui.label(RichText::new("Nothing to show").size(17.0));
                ui.label(theme::muted(
                    "No findings match the filters. Fixed and dismissed findings are hidden unless you tick them above.",
                ));
            });
            return;
        }
        let nerd = self.remembered.nerd;
        let project = self.open.as_ref().map(|open| &open.project);
        let mut clicked = None;
        // The title gets whatever the other columns leave.
        let spacing = ui.spacing().item_spacing.x * 6.0;
        let fixed = 78.0 + 46.0 + 140.0 + 88.0 + 108.0 + spacing;
        let title_width = (ui.available_width() - fixed).max(200.0);
        TableBuilder::new(ui)
            .id_salt("findings-table")
            .striped(true)
            .sense(egui::Sense::click())
            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
            .column(Column::exact(78.0))
            .column(Column::exact(46.0))
            .column(Column::exact(title_width).clip(true))
            .column(Column::exact(140.0).clip(true))
            .column(Column::exact(88.0))
            .column(Column::exact(108.0))
            .header(26.0, |mut header| {
                for name in ["Severity", "Score", "Finding", "Where", "Review", "Change"] {
                    header.col(|ui| {
                        ui.label(RichText::new(name).strong().color(theme::MUTED));
                    });
                }
            })
            .body(|body| {
                body.rows(30.0, list.len(), |mut row| {
                    let finding = &list[row.index()];
                    row.set_selected(self.findings.selected.as_ref() == Some(&finding.id));
                    row.col(|ui| {
                        let severity = finding.severity();
                        theme::badge(
                            ui,
                            theme::severity_name(severity),
                            theme::severity_color(severity),
                        );
                    });
                    row.col(|ui| {
                        if finding.cvss.is_some() {
                            ui.label(finding.score().to_string());
                        } else {
                            ui.label(theme::muted("–"));
                        }
                    });
                    row.col(|ui| {
                        let mut text = RichText::new(title(finding, nerd));
                        if finding.presence == Presence::Gone || finding.status == Status::Dismissed
                        {
                            text = text.color(theme::MUTED).strikethrough();
                        }
                        ui.label(text);
                    });
                    row.col(|ui| {
                        ui.label(theme::muted(asset_name(finding)));
                    });
                    row.col(|ui| {
                        let color = match finding.status {
                            Status::Confirmed => theme::GOOD,
                            Status::Dismissed => theme::MUTED,
                            Status::Open => theme::TEXT,
                        };
                        ui.label(RichText::new(theme::status_name(finding.status)).color(color));
                    });
                    row.col(|ui| {
                        let change = project.and_then(|project| project.change(finding));
                        ui.label(theme::muted(theme::change_name(change, finding.presence)));
                    });
                    if row.response().clicked() {
                        clicked = Some(finding.id.clone());
                    }
                });
            });
        if let Some(id) = clicked {
            self.findings.selected = Some(id);
            self.findings.fix_stack = 0;
        }
    }

    fn finding_detail(&mut self, ui: &mut egui::Ui) {
        let nerd = self.remembered.nerd;
        let Some(open) = &self.open else {
            return;
        };
        let Some(finding) = self
            .findings
            .selected
            .as_ref()
            .and_then(|id| {
                open.project
                    .findings
                    .iter()
                    .find(|finding| finding.id == *id)
            })
            .cloned()
        else {
            ui.label(theme::muted(
                "Select a finding to see what it means and how to fix it.",
            ));
            return;
        };
        let project = open.project.clone();
        let explained = plain(&finding);
        let severity = finding.severity();

        ui.label(
            RichText::new(title(&finding, nerd))
                .size(19.0)
                .strong()
                .color(theme::TEXT),
        );
        if explained.is_some() && !nerd {
            ui.label(theme::muted(&finding.title));
        }
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            let label = match finding.cvss {
                Some(_) => format!("{} {}", theme::severity_name(severity), finding.score()),
                None => "Informational".to_owned(),
            };
            theme::badge(ui, &label, theme::severity_color(severity));
            theme::tag(ui, theme::status_name(finding.status), theme::MUTED);
            let change = theme::change_name(project.change(&finding), finding.presence);
            if !change.is_empty() {
                theme::tag(ui, change, theme::MUTED);
            }
            if finding.source == Source::Manual {
                theme::tag(ui, "Added by hand", theme::ACCENT);
            } else if finding.edited {
                theme::tag(ui, "Edited", theme::ACCENT);
            }
        });
        ui.add_space(6.0);

        // Review.
        let mut new_status = None;
        let mut edit = false;
        let mut delete = false;
        ui.horizontal_wrapped(|ui| {
            if finding.status != Status::Confirmed
                && ui
                    .button("Confirm")
                    .on_hover_text("You checked it and it is real.")
                    .clicked()
            {
                new_status = Some(Status::Confirmed);
            }
            if finding.status != Status::Dismissed
                && ui
                    .button("Dismiss")
                    .on_hover_text("A false alarm or an accepted risk. Reports leave it out.")
                    .clicked()
            {
                new_status = Some(Status::Dismissed);
            }
            if finding.status != Status::Open && ui.button("Reopen").clicked() {
                new_status = Some(Status::Open);
            }
            if ui
                .button("Edit…")
                .on_hover_text("Change the wording or the score.")
                .clicked()
            {
                edit = true;
            }
            if finding.source == Source::Manual && ui.button("Delete").clicked() {
                delete = true;
            }
        });
        if let Some(status) = new_status {
            let id = finding.id.clone();
            self.change(|project| {
                if let Some(finding) = project.findings.iter_mut().find(|item| item.id == id) {
                    finding.status = status;
                }
                Ok(())
            });
        }
        if edit {
            self.findings.editor = Some(Editor {
                id: Some(finding.id.clone()),
                text: FindingText::of(&finding),
                references: finding.references.join("\n"),
                cwe: finding.cwe.map(|cwe| cwe.to_string()).unwrap_or_default(),
                error: None,
            });
        }
        if delete {
            self.findings.confirm_delete = Some(finding.id.clone());
        }
        if self.findings.confirm_delete.as_deref() == Some(finding.id.as_str()) {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Delete this finding?").color(theme::BAD));
                if ui.button("Delete").clicked() {
                    let id = finding.id.clone();
                    if self.change(|project| {
                        manual::remove(project, &id)
                            .map(drop)
                            .map_err(|e| e.to_string())
                    }) {
                        self.findings.selected = None;
                    }
                    self.findings.confirm_delete = None;
                }
                if ui.button("Keep").clicked() {
                    self.findings.confirm_delete = None;
                }
            });
        }
        ui.separator();

        if let Some(explained) = explained {
            theme::section(ui, "What this means", "");
            theme::prose(ui, explained.impact, theme::TEXT);
            ui.add_space(2.0);
            ui.label(theme::muted(format!(
                "Work to fix: {}",
                explained.effort.describe()
            )));
            ui.add_space(6.0);
        }
        if !finding.description.is_empty() {
            theme::section(ui, "Details", "");
            theme::prose(ui, &finding.description, theme::TEXT);
            ui.add_space(6.0);
        }
        if !finding.remediation.is_empty() {
            theme::section(ui, "How to fix it", "");
            theme::prose(ui, &finding.remediation, theme::TEXT);
            ui.add_space(6.0);
        }

        let fixes = fixes(&project, &finding);
        if !fixes.is_empty() {
            theme::section(
                ui,
                "Settings to copy",
                "Chosen from what the site's responses say it runs on.",
            );
            let chosen = self.findings.fix_stack.min(fixes.len() - 1);
            ui.horizontal_wrapped(|ui| {
                for (index, fix) in fixes.iter().enumerate() {
                    if ui
                        .add(egui::Button::selectable(chosen == index, fix.stack))
                        .clicked()
                    {
                        self.findings.fix_stack = index;
                    }
                }
            });
            let fix = &fixes[chosen];
            theme::prose(ui, fix.place, theme::MUTED);
            let mut snippet = fix.snippet.clone();
            ui.add(
                egui::TextEdit::multiline(&mut snippet)
                    .code_editor()
                    .desired_width(f32::INFINITY)
                    .interactive(true),
            );
            if ui.button("Copy").clicked() {
                ui.ctx().copy_text(fix.snippet.clone());
                self.tell("Copied", true);
            }
            if let Some(note) = fix.note {
                theme::prose(ui, note, theme::WARN);
            }
            ui.add_space(6.0);
        }

        if !finding.evidence.is_empty() {
            theme::section(ui, "Where it was seen", "");
            for evidence in finding.evidence.iter().take(50) {
                ui.horizontal_wrapped(|ui| {
                    match &evidence.location {
                        Location::Web(url) => {
                            ui.hyperlink_to(RichText::new(url.as_str()).monospace(), url.as_str());
                        }
                        other => {
                            ui.label(RichText::new(other.to_string()).monospace());
                        }
                    }
                    if evidence.manual {
                        theme::tag(ui, "by hand", theme::ACCENT);
                    }
                });
                theme::prose(ui, &evidence.detail, theme::MUTED);
                ui.add_space(3.0);
            }
            if finding.evidence.len() > 50 {
                ui.label(theme::muted(format!(
                    "And {} more places.",
                    finding.evidence.len() - 50
                )));
            }
            ui.add_space(6.0);
        }

        if !finding.references.is_empty() {
            theme::section(ui, "More information", "");
            for reference in &finding.references {
                if reference.starts_with("https://") || reference.starts_with("http://") {
                    ui.hyperlink(reference);
                } else {
                    ui.label(reference);
                }
            }
            ui.add_space(6.0);
        }

        if nerd {
            theme::section(ui, "Technical", "");
            egui::Grid::new("finding-technical")
                .num_columns(2)
                .show(ui, |ui| {
                    ui.label(theme::muted("Vector"));
                    ui.label(
                        RichText::new(
                            finding
                                .cvss
                                .map(|vector| vector.to_string())
                                .unwrap_or_else(|| "none (informational)".to_owned()),
                        )
                        .monospace(),
                    );
                    ui.end_row();
                    if let Some(cwe) = finding.cwe {
                        ui.label(theme::muted("Weakness"));
                        ui.hyperlink_to(
                            format!("CWE-{cwe}"),
                            format!("https://cwe.mitre.org/data/definitions/{cwe}.html"),
                        );
                        ui.end_row();
                    }
                    ui.label(theme::muted("ID"));
                    ui.label(RichText::new(&finding.id).monospace());
                    ui.end_row();
                    ui.label(theme::muted("Since"));
                    ui.label(finding.since.format("%Y-%m-%d %H:%M UTC").to_string());
                    ui.end_row();
                });
        }
    }

    /// The window for adding or editing a finding.
    pub fn finding_editor(&mut self, ctx: &egui::Context) {
        let Some(editor) = &mut self.findings.editor else {
            return;
        };
        let mut open = true;
        let mut save = false;
        let mut cancel = false;
        let heading = if editor.id.is_some() {
            "Edit finding"
        } else {
            "Add a finding you verified"
        };
        egui::Window::new(heading)
            .open(&mut open)
            .collapsible(false)
            .resizable(true)
            .default_width(560.0)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                egui::Grid::new("editor")
                    .num_columns(2)
                    .spacing([10.0, 8.0])
                    .show(ui, |ui| {
                        ui.label("Title");
                        ui.add(
                            egui::TextEdit::singleline(&mut editor.text.title)
                                .hint_text("Unrestricted file upload on the careers page")
                                .desired_width(f32::INFINITY),
                        );
                        ui.end_row();

                        ui.label("CVSS 3.1 vector");
                        ui.vertical(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut editor.text.vector)
                                    .hint_text("AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:N")
                                    .font(egui::TextStyle::Monospace)
                                    .desired_width(f32::INFINITY),
                            );
                            match editor.text.parsed_vector() {
                                Ok(Some(vector)) => {
                                    let severity = vector.severity();
                                    ui.horizontal(|ui| {
                                        theme::badge(
                                            ui,
                                            &format!("{} {}", theme::severity_name(severity), vector.score()),
                                            theme::severity_color(severity),
                                        );
                                    });
                                }
                                Ok(None) => {
                                    ui.label(theme::muted("Leave blank for an informational finding."));
                                }
                                Err(_) => {
                                    ui.label(RichText::new("Not a complete vector yet").color(theme::WARN));
                                }
                            }
                            ui.hyperlink_to(
                                "Work out a vector with FIRST's calculator",
                                "https://www.first.org/cvss/calculator/3.1",
                            );
                        });
                        ui.end_row();

                        ui.label("What it is");
                        ui.add(
                            egui::TextEdit::multiline(&mut editor.text.description)
                                .hint_text("What the problem is and how it was found")
                                .desired_rows(4)
                                .desired_width(f32::INFINITY),
                        );
                        ui.end_row();

                        ui.label("How to fix it");
                        ui.add(
                            egui::TextEdit::multiline(&mut editor.text.remediation)
                                .desired_rows(3)
                                .desired_width(f32::INFINITY),
                        );
                        ui.end_row();

                        ui.label("Where");
                        ui.add(
                            egui::TextEdit::singleline(&mut editor.text.location)
                                .hint_text("https://example.com/careers")
                                .desired_width(f32::INFINITY),
                        );
                        ui.end_row();

                        ui.label("What you saw");
                        ui.add(
                            egui::TextEdit::multiline(&mut editor.text.detail)
                                .hint_text("The steps that showed it, such as: uploaded test.php and opened /uploads/test.php")
                                .desired_rows(2)
                                .desired_width(f32::INFINITY),
                        );
                        ui.end_row();

                        ui.label("Links");
                        ui.add(
                            egui::TextEdit::multiline(&mut editor.references)
                                .hint_text("One per line")
                                .desired_rows(2)
                                .desired_width(f32::INFINITY),
                        );
                        ui.end_row();

                        ui.label("CWE");
                        ui.add(
                            egui::TextEdit::singleline(&mut editor.cwe)
                                .hint_text("Such as 434")
                                .desired_width(80.0),
                        );
                        ui.end_row();
                    });
                if let Some(error) = &editor.error {
                    ui.label(RichText::new(error).color(theme::BAD));
                }
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui.add(theme::primary("Save")).clicked() {
                        save = true;
                    }
                    if ui.button("Cancel").clicked() {
                        cancel = true;
                    }
                });
            });
        if cancel || !open {
            self.findings.editor = None;
            return;
        }
        if !save {
            return;
        }
        let Some(mut editor) = self.findings.editor.take() else {
            return;
        };
        let cwe = editor.cwe.trim().trim_start_matches("CWE-");
        editor.text.cwe = if cwe.is_empty() {
            None
        } else {
            match cwe.parse() {
                Ok(number) => Some(number),
                Err(_) => {
                    editor.error = Some("The CWE is a number, such as 434.".to_owned());
                    self.findings.editor = Some(editor);
                    return;
                }
            }
        };
        editor.text.references = editor.references.lines().map(str::to_owned).collect();
        let text = editor.text.clone();
        let id = editor.id.clone();
        let mut added = None;
        let mut failure = None;
        let saved = self.change(|project| {
            let result = match &id {
                Some(id) => manual::edit(project, id, &text).map(|()| id.clone()),
                None => manual::add(project, &text),
            };
            match result {
                Ok(id) => {
                    added = Some(id);
                    Ok(())
                }
                Err(error) => {
                    failure = Some(error.to_string());
                    Err(error.to_string())
                }
            }
        });
        if saved {
            self.findings.selected = added;
            self.tell("Saved", true);
        } else {
            editor.error = failure.or_else(|| Some("Could not save the project.".to_owned()));
            self.findings.editor = Some(editor);
            self.message = None;
        }
    }
}
