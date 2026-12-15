//! Colours, type and the small pieces of interface used everywhere.

use std::sync::Arc;

use caliper_core::cvss::Severity;
use caliper_core::{Change, Presence, Status};
use eframe::egui::{
    self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Margin, RichText,
    Stroke, TextStyle, Visuals,
};

pub const ACCENT: Color32 = Color32::from_rgb(64, 140, 255);
pub const BACKGROUND: Color32 = Color32::from_rgb(20, 23, 28);
pub const PANEL: Color32 = Color32::from_rgb(27, 31, 38);
pub const CARD: Color32 = Color32::from_rgb(34, 39, 47);
pub const BORDER: Color32 = Color32::from_rgb(48, 54, 64);
pub const TEXT: Color32 = Color32::from_rgb(222, 226, 232);
pub const MUTED: Color32 = Color32::from_rgb(140, 148, 160);
pub const GOOD: Color32 = Color32::from_rgb(52, 168, 98);
pub const WARN: Color32 = Color32::from_rgb(230, 162, 60);
pub const BAD: Color32 = Color32::from_rgb(220, 70, 70);

pub fn severity_color(severity: Severity) -> Color32 {
    match severity {
        Severity::Critical => Color32::from_rgb(176, 32, 70),
        Severity::High => Color32::from_rgb(214, 72, 48),
        Severity::Medium => Color32::from_rgb(214, 150, 36),
        Severity::Low => Color32::from_rgb(56, 132, 214),
        Severity::None => Color32::from_rgb(100, 108, 120),
    }
}

pub fn severity_name(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "Critical",
        Severity::High => "High",
        Severity::Medium => "Medium",
        Severity::Low => "Low",
        Severity::None => "Info",
    }
}

pub fn status_name(status: Status) -> &'static str {
    match status {
        Status::Open => "To review",
        Status::Confirmed => "Confirmed",
        Status::Dismissed => "Dismissed",
    }
}

pub fn change_name(change: Option<Change>, presence: Presence) -> &'static str {
    if presence == Presence::Gone {
        return "Fixed";
    }
    match change {
        Some(Change::New) => "New",
        Some(Change::Unchanged) => "Unchanged",
        Some(Change::Fixed) => "Fixed",
        Some(Change::NotChecked) => "Not rechecked",
        None => "",
    }
}

/// The look of the whole app.
pub fn apply(ctx: &egui::Context) {
    let mut visuals = Visuals::dark();
    visuals.panel_fill = PANEL;
    visuals.window_fill = PANEL;
    visuals.extreme_bg_color = BACKGROUND;
    visuals.faint_bg_color = Color32::from_rgb(31, 35, 43);
    visuals.hyperlink_color = ACCENT;
    visuals.selection.bg_fill = Color32::from_rgb(38, 78, 140);
    visuals.selection.stroke = Stroke::new(1.0, TEXT);
    visuals.window_stroke = Stroke::new(1.0, BORDER);
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, BORDER);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, TEXT);
    visuals.widgets.inactive.bg_fill = CARD;
    visuals.widgets.inactive.weak_bg_fill = CARD;
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, TEXT);
    visuals.widgets.hovered.weak_bg_fill = Color32::from_rgb(44, 51, 62);
    visuals.widgets.hovered.bg_fill = Color32::from_rgb(44, 51, 62);
    visuals.widgets.active.weak_bg_fill = Color32::from_rgb(52, 60, 74);
    for widget in [
        &mut visuals.widgets.noninteractive,
        &mut visuals.widgets.inactive,
        &mut visuals.widgets.hovered,
        &mut visuals.widgets.active,
        &mut visuals.widgets.open,
    ] {
        widget.corner_radius = CornerRadius::same(5);
    }
    visuals.window_corner_radius = CornerRadius::same(8);
    ctx.set_visuals(visuals);
    ctx.global_style_mut(|style| {
        style.spacing.item_spacing = egui::vec2(8.0, 6.0);
        style.spacing.button_padding = egui::vec2(10.0, 5.0);
        style.spacing.interact_size.y = 26.0;
        style.text_styles = [
            (
                TextStyle::Heading,
                FontId::new(21.0, FontFamily::Proportional),
            ),
            (TextStyle::Body, FontId::new(14.5, FontFamily::Proportional)),
            (
                TextStyle::Button,
                FontId::new(14.5, FontFamily::Proportional),
            ),
            (
                TextStyle::Small,
                FontId::new(12.0, FontFamily::Proportional),
            ),
            (
                TextStyle::Monospace,
                FontId::new(13.0, FontFamily::Monospace),
            ),
        ]
        .into();
    });
    install_fonts(ctx);
}

/// Uses the system's own interface font where there is one, so the app looks
/// at home. egui's built-in fonts remain as a fallback.
fn install_fonts(ctx: &egui::Context) {
    let candidates: &[(&str, FontFamily, &[&str])] = &[
        (
            "system-ui",
            FontFamily::Proportional,
            &[
                "C:\\Windows\\Fonts\\segoeui.ttf",
                "/System/Library/Fonts/SFNS.ttf",
                "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
            ],
        ),
        (
            "system-mono",
            FontFamily::Monospace,
            &[
                "C:\\Windows\\Fonts\\consola.ttf",
                "/System/Library/Fonts/Menlo.ttc",
                "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
            ],
        ),
    ];
    let mut fonts = FontDefinitions::default();
    let mut changed = false;
    for (name, family, paths) in candidates {
        if let Some(bytes) = paths.iter().find_map(|path| std::fs::read(path).ok()) {
            fonts
                .font_data
                .insert((*name).to_owned(), Arc::new(FontData::from_owned(bytes)));
            fonts
                .families
                .entry(family.clone())
                .or_default()
                .insert(0, (*name).to_owned());
            changed = true;
        }
    }
    if changed {
        ctx.set_fonts(fonts);
    }
}

/// A small coloured label, such as a severity.
pub fn badge(ui: &mut egui::Ui, text: &str, color: Color32) {
    egui::Frame::new()
        .fill(color)
        .corner_radius(CornerRadius::same(4))
        .inner_margin(Margin::symmetric(7, 2))
        .show(ui, |ui| {
            ui.label(
                RichText::new(text)
                    .color(Color32::WHITE)
                    .size(12.0)
                    .strong(),
            );
        });
}

/// A quiet label with a border, for statuses.
pub fn tag(ui: &mut egui::Ui, text: &str, color: Color32) {
    egui::Frame::new()
        .stroke(Stroke::new(1.0, color))
        .corner_radius(CornerRadius::same(4))
        .inner_margin(Margin::symmetric(6, 1))
        .show(ui, |ui| {
            ui.label(RichText::new(text).color(color).size(12.0));
        });
}

/// A raised box that groups related things.
pub fn card<R>(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    egui::Frame::new()
        .fill(CARD)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(14))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            // Columns justify their contents, which spreads out the words of
            // wrapped text.
            ui.with_layout(egui::Layout::top_down(egui::Align::LEFT), add)
                .inner
        })
        .inner
}

/// A column laid out like the rest of the app, without justified text.
pub fn column<R>(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    ui.with_layout(egui::Layout::top_down(egui::Align::LEFT), add)
        .inner
}

/// A heading for a part of a page, with a line explaining it.
pub fn section(ui: &mut egui::Ui, title: &str, explanation: &str) {
    ui.add_space(4.0);
    ui.label(RichText::new(title).size(16.0).strong().color(TEXT));
    if !explanation.is_empty() {
        ui.label(RichText::new(explanation).color(MUTED));
    }
    ui.add_space(2.0);
}

/// Text that may hold `code` between backticks, as check descriptions do.
/// The code is shown in a monospaced font instead of with its backticks.
pub fn prose(ui: &mut egui::Ui, text: &str, color: Color32) {
    use egui::text::{LayoutJob, TextFormat};
    if text.matches('`').count() % 2 == 1 {
        ui.label(RichText::new(text).color(color));
        return;
    }
    let body = TextStyle::Body.resolve(ui.style());
    let code = FontId::new(body.size * 0.92, FontFamily::Monospace);
    let mut job = LayoutJob::default();
    job.wrap.max_width = ui.available_width();
    for (index, part) in text.split('`').enumerate() {
        if part.is_empty() {
            continue;
        }
        let format = if index % 2 == 1 {
            TextFormat {
                font_id: code.clone(),
                color: Color32::from_rgb(196, 214, 255),
                background: BACKGROUND,
                ..Default::default()
            }
        } else {
            TextFormat {
                font_id: body.clone(),
                color,
                ..Default::default()
            }
        };
        job.append(part, 0.0, format);
    }
    ui.label(job);
}

/// A plural such as "1 plugin" or "3 plugins".
pub fn count(number: usize, one: &str, many: &str) -> String {
    format!("{number} {}", if number == 1 { one } else { many })
}

pub fn muted(text: impl Into<String>) -> RichText {
    RichText::new(text).color(MUTED)
}

/// A button that stands out as the main thing to do.
pub fn primary(text: &str) -> egui::Button<'_> {
    egui::Button::new(RichText::new(text).color(Color32::WHITE).strong()).fill(ACCENT)
}

/// The window's icon: a ring with an opening, like the jaws of a caliper.
pub fn icon() -> egui::IconData {
    let size = 64_u32;
    let mut rgba = Vec::with_capacity((size * size * 4) as usize);
    let centre = (size as f32 - 1.0) / 2.0;
    for y in 0..size {
        for x in 0..size {
            let (dx, dy) = (x as f32 - centre, y as f32 - centre);
            // A square with rounded corners.
            let corner = 14.0;
            let qx = (dx.abs() - (centre - corner)).max(0.0);
            let qy = (dy.abs() - (centre - corner)).max(0.0);
            let inside = (qx * qx + qy * qy).sqrt() <= corner;
            let distance = (dx * dx + dy * dy).sqrt();
            let angle = dy.atan2(dx).to_degrees();
            let ring = (13.0..=21.0).contains(&distance) && !(-35.0..=35.0).contains(&angle);
            let pixel = if !inside {
                [0, 0, 0, 0]
            } else if ring {
                [255, 255, 255, 255]
            } else {
                [ACCENT.r(), ACCENT.g(), ACCENT.b(), 255]
            };
            rgba.extend_from_slice(&pixel);
        }
    }
    egui::IconData {
        rgba,
        width: size,
        height: size,
    }
}
