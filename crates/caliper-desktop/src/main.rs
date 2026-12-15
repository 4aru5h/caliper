//! Caliper as a desktop app: the same scans, review and reports as the
//! `caliper` command, in a window.

// No console window behind the app in release builds on Windows.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod dashboard;
mod explorer;
mod findings;
mod report;
mod scan;
mod settings;
mod tasks;
mod theme;

use eframe::egui;

fn main() -> eframe::Result {
    // A project given on the command line, as when opened from Explorer.
    let project = std::env::args_os().nth(1).map(std::path::PathBuf::from);
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Caliper")
            .with_inner_size([1200.0, 660.0])
            .with_min_inner_size([860.0, 520.0])
            .with_icon(theme::icon()),
        persist_window: true,
        centered: true,
        ..Default::default()
    };
    eframe::run_native(
        "Caliper",
        options,
        Box::new(|creation| Ok(Box::new(app::App::new(creation, project)))),
    )
}
