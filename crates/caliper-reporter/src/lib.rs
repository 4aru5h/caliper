//! Client deliverables: a simple or technical report, a monthly page for the
//! owner, any of these as a PDF, and SARIF.

mod diagram;
mod html;
mod owner;
mod pdf;
mod posture;
mod proof;
mod sarif;

use std::cmp::Reverse;

use caliper_core::{AssessmentProject, Finding, Presence, Status};
use url::Url;

pub use html::{MAX_LOGO_BYTES, Style, logo_from_bytes, logo_size, render_html, svg_problem};
pub use owner::render_owner;
pub use pdf::{PdfError, export_pdf};
pub use proof::{proof_digest, render_proof};
pub use sarif::render_sarif;

/// The findings a client should act on, most severe first.
///
/// Leaves out dismissed findings and those that are gone.
pub fn reportable(project: &AssessmentProject) -> Vec<&Finding> {
    let mut findings: Vec<_> = project
        .findings
        .iter()
        .filter(|finding| finding.presence != Presence::Gone && finding.status != Status::Dismissed)
        .collect();
    findings.sort_by_key(|finding| (Reverse(finding.score()), &finding.id));
    findings
}

/// Parses a web address, refusing others such as `javascript:`.
fn web_url(text: &str) -> Option<Url> {
    Url::parse(text)
        .ok()
        .filter(|url| matches!(url.scheme(), "http" | "https"))
}
