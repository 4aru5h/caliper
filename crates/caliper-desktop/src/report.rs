//! The Report tab: what the report says about the client and you, this
//! month's notes, and exporting.

use std::path::PathBuf;

use caliper_core::Month;
use caliper_engine::report::{ReportFormat, ReportKind, write};
use eframe::egui::{self, RichText};
use tokio::runtime::Runtime;

use crate::app::App;
use crate::tasks::Pending;
use crate::theme;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Style {
    Simple,
    Technical,
    Monthly,
    Proof,
}

pub struct ReportView {
    style: Style,
    month: String,
    details: Option<Details>,
    notes: Option<(String, [String; 4])>,
    export: Option<Pending<Result<PathBuf, String>>>,
    pub last: Option<Result<PathBuf, String>>,
    /// Saving needs the whole app, so it waits until the form is drawn.
    save_details: bool,
    save_notes: bool,
}

#[derive(Clone)]
struct Details {
    client: String,
    title: String,
    prepared_by: String,
    contact: String,
    summary: String,
}

impl Default for ReportView {
    fn default() -> Self {
        Self {
            style: Style::Simple,
            month: Month::of(chrono::Local::now().date_naive()).to_string(),
            details: None,
            notes: None,
            export: None,
            last: None,
            save_details: false,
            save_notes: false,
        }
    }
}

impl ReportView {
    pub fn is_busy(&self) -> bool {
        self.export.is_some()
    }

    pub fn poll(&mut self, _runtime: &Runtime) {
        if let Some(result) = self.export.as_ref().and_then(Pending::poll) {
            self.last = Some(result);
            self.export = None;
        }
    }
}

impl App {
    pub fn report_tab(&mut self, ui: &mut egui::Ui) {
        let Some(open) = &self.open else {
            return;
        };
        let project = open.project.clone();
        let project_path = open.path.clone();
        let view = &mut self.report;
        let details = view.details.get_or_insert_with(|| Details {
            client: project.client.clone(),
            title: project.name.clone(),
            prepared_by: project.report.prepared_by.clone(),
            contact: project.report.contact.clone(),
            summary: project.report.summary.clone(),
        });

        ui.columns(2, |columns| {
            let (save_details, save_notes, month) = theme::column(&mut columns[0], |ui| {
            theme::section(ui, "Report details", "Printed on the cover and in the summary.");
            egui::Grid::new("report-details")
                .num_columns(2)
                .spacing([12.0, 8.0])
                .show(ui, |ui| {
                    for (label, value, hint) in [
                        ("Client", &mut details.client, "Acme Ltd"),
                        ("Title", &mut details.title, "Web Security Assessment"),
                        ("Prepared by", &mut details.prepared_by, "Your name or company"),
                        ("Contact", &mut details.contact, "you@example.com"),
                    ] {
                        ui.label(label);
                        ui.add(egui::TextEdit::singleline(value).hint_text(hint).desired_width(f32::INFINITY));
                        ui.end_row();
                    }
                    ui.label("Summary");
                    ui.add(
                        egui::TextEdit::multiline(&mut details.summary)
                            .hint_text("Leave blank to use the summary Caliper writes")
                            .desired_rows(4)
                            .desired_width(f32::INFINITY),
                    );
                    ui.end_row();
                });
            let save_details = ui.button("Save details").clicked();

            ui.add_space(12.0);
            theme::section(
                ui,
                "This month's work",
                "For the monthly page for the owner. A sentence each is enough.",
            );
            ui.horizontal(|ui| {
                ui.label("Month");
                ui.add(egui::TextEdit::singleline(&mut view.month).desired_width(90.0));
            });
            let month: Option<Month> = view.month.trim().parse().ok();
            if let Some(month) = month {
                let current = &view.notes;
                if current.as_ref().is_none_or(|(known, _)| *known != month.to_string()) {
                    let notes = project.months.get(&month).cloned().unwrap_or_default();
                    view.notes = Some((
                        month.to_string(),
                        [notes.training, notes.accounts, notes.backups, notes.decisions],
                    ));
                }
            }
            let mut save_notes = false;
            if let Some((_, notes)) = &mut view.notes {
                egui::Grid::new("notes").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
                    let labels = [
                        ("Staff training", "Ran a phishing drill; 2 of 12 clicked"),
                        ("Accounts", "Removed two former staff accounts"),
                        ("Backups", "Restored last week's backup as a test"),
                        ("Decisions", "Approve the move to a password manager"),
                    ];
                    for ((label, hint), value) in labels.into_iter().zip(notes.iter_mut()) {
                        ui.label(label);
                        ui.add(egui::TextEdit::singleline(value).hint_text(hint).desired_width(f32::INFINITY));
                        ui.end_row();
                    }
                });
                save_notes = ui.add_enabled(month.is_some(), egui::Button::new("Save notes")).clicked();
            } else {
                ui.label(RichText::new("Write the month as 2026-12.").color(theme::WARN));
            }

            (save_details, save_notes, month)
            });
            theme::column(&mut columns[1], |ui| {
            theme::section(ui, "Export", "");
            for (style, name, explanation) in [
                (Style::Simple, "For the client", "Plain language: what each problem means for the business."),
                (Style::Technical, "Technical", "For developers and auditors: CVSS vectors, raw telemetry and full evidence."),
                (Style::Monthly, "Monthly, for the owner", "One page about the month: what was checked, what changed and your work."),
                (Style::Proof, "Verification certificate", "One or two pages proving the fixes: the score before and after, every finding a later scan found fixed, and a SHA-256 digest."),
            ] {
                ui.radio_value(&mut view.style, style, RichText::new(name).strong());
                ui.label(theme::muted(explanation));
                ui.add_space(4.0);
            }
            let busy = view.export.is_some();
            let mut chosen = None;
            ui.horizontal(|ui| {
                if ui.add_enabled(!busy, theme::primary("Export PDF…")).clicked() {
                    chosen = Some(ReportFormat::Pdf);
                }
                if ui.add_enabled(!busy, egui::Button::new("HTML…")).clicked() {
                    chosen = Some(ReportFormat::Html);
                }
                if ui
                    .add_enabled(
                        !busy && matches!(view.style, Style::Simple | Style::Technical),
                        egui::Button::new("SARIF…"),
                    )
                    .on_hover_text("For code-scanning tools such as GitHub's")
                    .clicked()
                {
                    chosen = Some(ReportFormat::Sarif);
                }
            });
            ui.label(theme::muted("PDFs are printed with Microsoft Edge or Google Chrome, so one of them must be installed."));
            if busy {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label("Writing the report…");
                });
            }
            match &view.last {
                Some(Ok(path)) => {
                    ui.add_space(6.0);
                    let name = path
                        .file_name()
                        .map(|name| name.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    ui.label(RichText::new(format!("Saved {name}")).color(theme::GOOD))
                        .on_hover_text(path.display().to_string());
                    ui.horizontal(|ui| {
                        if ui.button("Open").clicked() {
                            let _ = open::that_detached(path);
                        }
                        if ui.button("Show in folder").clicked()
                            && let Some(folder) = path.parent()
                        {
                            let _ = open::that_detached(folder);
                        }
                    });
                }
                Some(Err(error)) => {
                    ui.label(RichText::new(error).color(theme::BAD));
                }
                None => {}
            }

            if let Some(format) = chosen {
                let kind = match view.style {
                    Style::Simple => Some(ReportKind::Simple),
                    Style::Technical => Some(ReportKind::Technical),
                    Style::Monthly => month.map(ReportKind::Owner),
                    Style::Proof => Some(ReportKind::Proof),
                };
                let Some(kind) = kind else {
                    view.last = Some(Err("Write the month as 2026-12.".to_owned()));
                    return;
                };
                let (extension, filter) = match format {
                    ReportFormat::Pdf => ("pdf", "PDF"),
                    ReportFormat::Html => ("html", "Web page"),
                    ReportFormat::Sarif => ("sarif", "SARIF"),
                };
                let stem = project
                    .client
                    .split(|c: char| !c.is_alphanumeric())
                    .filter(|word| !word.is_empty())
                    .collect::<Vec<_>>()
                    .join("-");
                let suffix = match view.style {
                    Style::Simple => "report".to_owned(),
                    Style::Technical => "technical-report".to_owned(),
                    Style::Monthly => format!("monthly-{}", view.month.trim()),
                    Style::Proof => "verification-certificate".to_owned(),
                };
                let dialog = rfd::FileDialog::new()
                    .set_title("Save the report")
                    .add_filter(filter, &[extension])
                    .set_file_name(format!("{stem}-{suffix}.{extension}"));
                let dialog = match project_path.parent() {
                    Some(folder) => dialog.set_directory(folder),
                    None => dialog,
                };
                if let Some(out) = dialog.save_file() {
                    let project = project.clone();
                    let project_path = project_path.clone();
                    view.export = Some(Pending::blocking(&self.runtime, ui.ctx(), move || {
                        write(&project, &project_path, &out, format, kind).map(|()| out)
                    }));
                    view.last = None;
                }
            }

            view.save_details |= save_details;
            view.save_notes |= save_notes;
            });
        });

        if std::mem::take(&mut self.report.save_details)
            && let Some(details) = self.report.details.clone()
            && self.change(|project| {
                project.client = details.client.trim().to_owned();
                project.name = details.title.trim().to_owned();
                project.report.prepared_by = details.prepared_by.trim().to_owned();
                project.report.contact = details.contact.trim().to_owned();
                project.report.summary = details.summary.trim().to_owned();
                Ok(())
            })
        {
            self.tell("Saved the report details", true);
        }
        if std::mem::take(&mut self.report.save_notes)
            && let Some((month, notes)) = self.report.notes.clone()
            && let Ok(month) = month.parse::<Month>()
        {
            if notes.iter().any(|note| note.chars().count() > 200) {
                self.tell(
                    "Keep each note under 200 characters, so the page fits.",
                    false,
                );
            } else if self.change(|project| {
                let [training, accounts, backups, decisions] = notes;
                project.months.insert(
                    month,
                    caliper_core::MonthlyNotes {
                        training,
                        accounts,
                        backups,
                        decisions,
                    },
                );
                Ok(())
            }) {
                self.tell(format!("Saved the notes for {}", month.describe()), true);
            }
        }
    }
}
