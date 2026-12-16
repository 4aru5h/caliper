//! The Site map: everything the scans saw, for checking a finding or
//! looking around. Pages and their headers, software, DNS records, devices.

use caliper_core::{Asset, DnsAnswer, ResourceKind, Software, SoftwareKind};
use eframe::egui::{self, RichText};
use egui_extras::{Column, TableBuilder};

use crate::app::App;
use crate::theme;

#[derive(Default)]
pub struct ExplorerView {
    pub asset: usize,
    pub page: Option<usize>,
    pub filter: String,
}

fn kind_name(kind: ResourceKind) -> &'static str {
    match kind {
        ResourceKind::Document => "Page",
        ResourceKind::Script => "Script",
        ResourceKind::Stylesheet => "Style sheet",
        ResourceKind::SourceMap => "Source map",
        ResourceKind::Other => "File",
    }
}

fn software_note(software: &Software) -> (String, egui::Color32) {
    if let Some(reason) = &software.withdrawn {
        return (format!("Withdrawn: {reason}"), theme::BAD);
    }
    if software.kind == SoftwareKind::Technology {
        let note = match software.version {
            Some(_) => "Version checked against well-known vulnerabilities",
            None => "Version not revealed",
        };
        return (note.to_owned(), theme::MUTED);
    }
    match (&software.version, &software.latest) {
        (Some(version), Some(latest))
            if caliper_auditor::wordpress::compare_versions(latest, version).is_gt() =>
        {
            (format!("Out of date; {latest} is available"), theme::WARN)
        }
        (Some(_), Some(_)) => ("Up to date".to_owned(), theme::GOOD),
        (None, _) => ("Version not revealed".to_owned(), theme::MUTED),
        (Some(_), None) => ("Newest version not checked".to_owned(), theme::MUTED),
    }
}

impl App {
    pub fn explorer_tab(&mut self, ui: &mut egui::Ui) {
        let Some(open) = &self.open else {
            return;
        };
        let names: Vec<(String, &'static str)> = open
            .project
            .assets()
            .map(|asset| {
                let kind = match asset {
                    Asset::Website(_) => "Website",
                    Asset::Domain(_) => "Domain",
                    Asset::Network(_) => "Network",
                };
                (asset.name(), kind)
            })
            .collect();
        if self.explorer.asset >= names.len() {
            self.explorer.asset = 0;
        }
        egui::Panel::left("explorer-assets")
            .resizable(true)
            .default_size(230.0)
            .frame(
                egui::Frame::new()
                    .fill(theme::PANEL)
                    .inner_margin(egui::Margin::same(12)),
            )
            .show(ui, |ui| {
                theme::section(ui, "Assets", "");
                for (index, (name, kind)) in names.iter().enumerate() {
                    let label = format!("{name}\n{kind}");
                    if ui
                        .add(egui::Button::selectable(
                            self.explorer.asset == index,
                            label,
                        ))
                        .clicked()
                    {
                        self.explorer.asset = index;
                        self.explorer.page = None;
                    }
                }
            });
        egui::CentralPanel::default().show(ui, |ui| {
            let Some(open) = &self.open else {
                return;
            };
            let project = open.project.clone();
            match project.assets().nth(self.explorer.asset) {
                Some(Asset::Website(website)) => match &website.scan {
                    Some(scan) => self.website_map(ui, scan),
                    None => {
                        ui.label(theme::muted("Not scanned yet."));
                    }
                },
                Some(Asset::Domain(domain)) => match &domain.scan {
                    Some(scan) => {
                        theme::section(ui, &domain.name.to_string(), "What public DNS servers answered.");
                        egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
                            egui::Grid::new("dns").striped(true).num_columns(3).spacing([16.0, 6.0]).show(ui, |ui| {
                                for header in ["Name", "Type", "Answer"] {
                                    ui.label(RichText::new(header).strong().color(theme::MUTED));
                                }
                                ui.end_row();
                                for lookup in &scan.lookups {
                                    ui.label(RichText::new(&lookup.name).monospace());
                                    ui.label(lookup.kind.to_string());
                                    match &lookup.answer {
                                        DnsAnswer::Records(records) => {
                                            ui.label(RichText::new(records.join("\n")).monospace());
                                        }
                                        DnsAnswer::NoRecords => {
                                            ui.label(theme::muted("no records"));
                                        }
                                        DnsAnswer::NoSuchName => {
                                            ui.label(theme::muted("no such name"));
                                        }
                                        DnsAnswer::Failed => {
                                            ui.label(RichText::new("no answer").color(theme::WARN));
                                        }
                                    }
                                    ui.end_row();
                                }
                            });
                            if !scan.subdomains.is_empty() {
                                theme::section(ui, "Subdomains", "From public certificate logs. Caliper didn't contact them.");
                                for name in &scan.subdomains {
                                    ui.label(RichText::new(name).monospace());
                                }
                            }
                        });
                    }
                    None => {
                        ui.label(theme::muted("Not checked yet."));
                    }
                },
                Some(Asset::Network(network)) => match &network.scan {
                    Some(scan) => {
                        theme::section(
                            ui,
                            &network.range.to_string(),
                            &format!("{} addresses checked, {} devices answered.", scan.addresses, scan.devices.len()),
                        );
                        egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
                            for device in &scan.devices {
                                theme::card(ui, |ui| {
                                    ui.label(RichText::new(device.address.to_string()).strong().monospace());
                                    egui::Grid::new(("device", device.address)).num_columns(3).spacing([16.0, 4.0]).show(ui, |ui| {
                                        for service in &device.services {
                                            ui.label(RichText::new(service.port.to_string()).monospace());
                                            ui.label(&service.name);
                                            let detail = service
                                                .title
                                                .clone()
                                                .or_else(|| service.banner.clone())
                                                .unwrap_or_default();
                                            ui.label(theme::muted(detail));
                                            ui.end_row();
                                        }
                                    });
                                });
                                ui.add_space(6.0);
                            }
                        });
                    }
                    None => {
                        ui.label(theme::muted("Not scanned yet."));
                    }
                },
                None => {
                    ui.label(theme::muted("This project has nothing scanned yet."));
                }
            }
        });
    }

    fn website_map(&mut self, ui: &mut egui::Ui, scan: &caliper_core::ScanSnapshot) {
        if !scan.software.is_empty() {
            theme::section(
                ui,
                "Software",
                "Recognized from file addresses, the generator tag, readme files and style sheets.",
            );
            egui::Grid::new("software")
                .striped(true)
                .num_columns(4)
                .spacing([18.0, 5.0])
                .show(ui, |ui| {
                    for header in ["", "Version", "Seen in", ""] {
                        ui.label(RichText::new(header).strong().color(theme::MUTED));
                    }
                    ui.end_row();
                    for software in &scan.software {
                        let kind = match software.kind {
                            SoftwareKind::WordPress => "WordPress",
                            SoftwareKind::WordPressPlugin => "Plugin",
                            SoftwareKind::WordPressTheme => "Theme",
                            SoftwareKind::Technology => "Software",
                        };
                        ui.horizontal(|ui| {
                            theme::tag(ui, kind, theme::MUTED);
                            ui.label(&software.slug);
                        });
                        ui.label(
                            software
                                .version
                                .clone()
                                .unwrap_or_else(|| "unknown".to_owned()),
                        );
                        ui.label(theme::muted(&software.how));
                        let (note, color) = software_note(software);
                        ui.label(RichText::new(note).color(color));
                        ui.end_row();
                    }
                });
            ui.add_space(10.0);
        }

        let filter = self.explorer.filter.to_lowercase();
        let pages: Vec<(usize, &caliper_core::CrawledPage)> = scan
            .pages
            .iter()
            .enumerate()
            .filter(|(_, page)| {
                filter.is_empty() || page.url.as_str().to_lowercase().contains(&filter)
            })
            .collect();
        ui.horizontal(|ui| {
            theme::section(ui, "Requests", "");
            ui.add(
                egui::TextEdit::singleline(&mut self.explorer.filter)
                    .hint_text("Filter addresses")
                    .desired_width(220.0),
            );
            ui.label(theme::muted(format!(
                "{} of {}",
                pages.len(),
                scan.pages.len()
            )));
        });

        let selected = self.explorer.page;
        let detail_height = if selected.is_some() { 280.0 } else { 0.0 };
        let mut clicked = None;
        let table_height = (ui.available_height() - detail_height - 20.0).max(160.0);
        ui.push_id("pages", |ui| {
            TableBuilder::new(ui)
                .striped(true)
                .sense(egui::Sense::click())
                .max_scroll_height(table_height)
                .min_scrolled_height(table_height)
                .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                .column(Column::exact(54.0))
                .column(Column::exact(86.0))
                .column(Column::remainder().clip(true))
                .column(Column::initial(220.0).clip(true))
                .header(24.0, |mut header| {
                    for name in ["Status", "Type", "Address", "Title"] {
                        header.col(|ui| {
                            ui.label(RichText::new(name).strong().color(theme::MUTED));
                        });
                    }
                })
                .body(|body| {
                    body.rows(24.0, pages.len(), |mut row| {
                        let (index, page) = pages[row.index()];
                        row.set_selected(selected == Some(index));
                        row.col(|ui| {
                            let color = match page.status {
                                200..=299 => theme::GOOD,
                                300..=399 => theme::ACCENT,
                                404 | 410 => theme::MUTED,
                                _ => theme::WARN,
                            };
                            ui.label(
                                RichText::new(page.status.to_string())
                                    .color(color)
                                    .monospace(),
                            );
                        });
                        row.col(|ui| {
                            ui.label(theme::muted(kind_name(page.kind)));
                        });
                        row.col(|ui| {
                            ui.label(RichText::new(page.url.as_str()).monospace());
                        });
                        row.col(|ui| {
                            ui.label(page.title.clone().unwrap_or_default());
                        });
                        if row.response().clicked() {
                            clicked = Some(index);
                        }
                    });
                });
        });
        if let Some(index) = clicked {
            self.explorer.page = if selected == Some(index) {
                None
            } else {
                Some(index)
            };
        }

        if let Some(page) = self.explorer.page.and_then(|index| scan.pages.get(index)) {
            ui.separator();
            egui::ScrollArea::vertical()
                .id_salt("page-detail")
                .max_height(detail_height)
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    ui.label(RichText::new(page.url.as_str()).monospace().strong());
                    ui.columns(2, |columns| {
                        columns[0].label(RichText::new("Response headers").strong());
                        egui::Grid::new("headers")
                            .num_columns(2)
                            .spacing([10.0, 2.0])
                            .show(&mut columns[0], |ui| {
                                for header in &page.headers {
                                    ui.label(
                                        RichText::new(&header.name).monospace().color(theme::MUTED),
                                    );
                                    ui.label(RichText::new(&header.value).monospace());
                                    ui.end_row();
                                }
                            });
                        let ui = &mut columns[1];
                        if !page.forms.is_empty() {
                            ui.label(RichText::new("Forms").strong());
                            for form in &page.forms {
                                let fields: Vec<String> = form
                                    .inputs
                                    .iter()
                                    .map(|input| match &input.name {
                                        Some(name) => format!("{name} ({})", input.kind),
                                        None => input.kind.clone(),
                                    })
                                    .collect();
                                ui.label(
                                    RichText::new(format!("{} {}", form.method, form.action))
                                        .monospace(),
                                );
                                ui.label(theme::muted(fields.join(", ")));
                            }
                        }
                        if !page.subresources.is_empty() {
                            ui.label(RichText::new("Loads").strong());
                            for resource in page.subresources.iter().take(60) {
                                ui.label(
                                    RichText::new(resource.url.as_str())
                                        .monospace()
                                        .color(theme::MUTED),
                                );
                            }
                        }
                    });
                });
        }
    }
}
