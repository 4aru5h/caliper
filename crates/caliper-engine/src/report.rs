//! Writes a project's reports.

use std::path::Path;

use caliper_core::{AssessmentProject, Month, write_atomically};
use caliper_reporter::Style;
use chrono::Utc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportKind {
    /// For the client, in plain language.
    Simple,
    /// For developers and auditors.
    Technical,
    /// One page for the owner about a month.
    Owner(Month),
    /// The verification certificate: what a later scan proved fixed.
    Proof,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportFormat {
    Html,
    Pdf,
    Sarif,
}

impl ReportFormat {
    /// The format a file name asks for.
    pub fn of(path: &Path) -> Option<Self> {
        let name = path.file_name()?.to_str()?.to_ascii_lowercase();
        if name.ends_with(".pdf") {
            Some(Self::Pdf)
        } else if name.ends_with(".sarif") || name.ends_with(".sarif.json") {
            Some(Self::Sarif)
        } else if name.ends_with(".html") || name.ends_with(".htm") {
            Some(Self::Html)
        } else {
            None
        }
    }
}

/// Writes a report. A PDF takes a few seconds, as it is printed by Edge or
/// Chrome, so call this off the interface's thread.
pub fn write(
    project: &AssessmentProject,
    project_path: &Path,
    out: &Path,
    format: ReportFormat,
    kind: ReportKind,
) -> Result<(), String> {
    let same_file = match (
        std::fs::canonicalize(project_path),
        std::fs::canonicalize(out),
    ) {
        (Ok(a), Ok(b)) => a == b,
        _ => project_path == out,
    };
    if same_file {
        return Err("a report can't replace its own project file".to_owned());
    }
    let now = Utc::now();
    let html = || match kind {
        ReportKind::Simple => caliper_reporter::render_html(project, now, Style::Simple),
        ReportKind::Technical => caliper_reporter::render_html(project, now, Style::Technical),
        ReportKind::Owner(month) => caliper_reporter::render_owner(project, month, now),
        ReportKind::Proof => caliper_reporter::render_proof(project, now),
    };
    let written = match format {
        ReportFormat::Html => write_atomically(out, html().as_bytes()).map_err(|e| e.to_string()),
        ReportFormat::Sarif => {
            let sarif = caliper_reporter::render_sarif(project);
            write_atomically(out, sarif.as_bytes()).map_err(|e| e.to_string())
        }
        ReportFormat::Pdf => caliper_reporter::export_pdf(&html(), out).map_err(|e| e.to_string()),
    };
    written.map_err(|error| format!("could not write {}: {error}", out.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_reports_and_never_over_the_project() {
        let folder = tempfile::tempdir().unwrap();
        let project_path = folder.path().join("client.caliper.json");
        let project = AssessmentProject::empty("Assessment", "Client");
        project.save(&project_path).unwrap();

        let html = folder.path().join("report.html");
        write(
            &project,
            &project_path,
            &html,
            ReportFormat::Html,
            ReportKind::Simple,
        )
        .unwrap();
        assert!(std::fs::read_to_string(&html).unwrap().contains("Client"));
        let sarif = folder.path().join("report.sarif");
        write(
            &project,
            &project_path,
            &sarif,
            ReportFormat::Sarif,
            ReportKind::Technical,
        )
        .unwrap();

        let over = write(
            &project,
            &project_path,
            &project_path,
            ReportFormat::Html,
            ReportKind::Simple,
        );
        assert!(over.is_err());
        assert!(AssessmentProject::load(&project_path).is_ok());
    }

    #[test]
    fn the_file_name_says_the_format() {
        assert_eq!(
            ReportFormat::of(Path::new("a.PDF")),
            Some(ReportFormat::Pdf)
        );
        assert_eq!(
            ReportFormat::of(Path::new("a.sarif.json")),
            Some(ReportFormat::Sarif)
        );
        assert_eq!(ReportFormat::of(Path::new("a.json")), None);
    }
}
