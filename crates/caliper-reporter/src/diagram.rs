//! Attack chains drawn as inline SVG: each finding of the chain, in order,
//! leading to the business impact.
//!
//! Everything is drawn in the document itself, with no scripts, links to
//! other files or IDs that two diagrams could share, so it prints the same in
//! a browser and in a PDF. `maud` escapes every label.

use caliper_core::cvss::Severity;
use maud::{Markup, html};

/// One box of the diagram.
pub(crate) struct Node<'a> {
    /// Such as `F-03`.
    pub reference: String,
    pub title: &'a str,
    pub severity: Severity,
}

const WIDTH: u32 = 150;
const HEIGHT: u32 = 58;
/// Between boxes in a row, where the arrow goes.
const GAP: u32 = 26;
/// Between rows.
const ROW_GAP: u32 = 30;
const PER_ROW: usize = 4;
/// Characters per line of a title, and lines per box.
const LINE: usize = 24;
const LINES: usize = 2;

/// Draws the chain `nodes` → `impact`.
pub(crate) fn chain(nodes: &[Node<'_>], impact: &str, severity: Severity) -> Markup {
    let total = nodes.len() + 1;
    let rows = total.div_ceil(PER_ROW);
    let columns = total.min(PER_ROW) as u32;
    let width = columns * WIDTH + (columns.saturating_sub(1)) * GAP;
    let height = rows as u32 * HEIGHT + (rows as u32).saturating_sub(1) * ROW_GAP;
    let place = |index: usize| -> (u32, u32) {
        let column = (index % PER_ROW) as u32;
        let row = (index / PER_ROW) as u32;
        (column * (WIDTH + GAP), row * (HEIGHT + ROW_GAP))
    };
    let mut described: Vec<String> = nodes
        .iter()
        .map(|node| format!("{} {}", node.reference, node.title))
        .collect();
    described.push(format!("Business impact: {impact}"));
    let label = described.join(", then ");

    html! {
        svg.chain-diagram xmlns="http://www.w3.org/2000/svg" role="img"
            viewBox={ "0 0 " (width) " " (height) }
            aria-label=(label)
        {
            title { (label) }
            @for index in 1..total {
                (connector(place(index - 1), place(index)))
            }
            @for (index, node) in nodes.iter().enumerate() {
                @let (x, y) = place(index);
                g transform={ "translate(" (x) " " (y) ")" } {
                    rect.node x="0.5" y="0.5" width=(WIDTH - 1) height=(HEIGHT - 1) rx="2" {}
                    rect.(severity_class(node.severity)) x="0.5" y="0.5" width="4" height=(HEIGHT - 1) {}
                    text.ref x="12" y="16" { (node.reference) " · " (severity_name(node.severity)) }
                    @for (line, text) in wrap(node.title).iter().enumerate() {
                        text.label x="12" y=(32 + line as u32 * 13) { (text) }
                    }
                }
            }
            @let (x, y) = place(total - 1);
            g transform={ "translate(" (x) " " (y) ")" } {
                rect.impact x="0.5" y="0.5" width=(WIDTH - 1) height=(HEIGHT - 1) rx="2" {}
                rect.(severity_class(severity)) x="0.5" y="0.5" width="4" height=(HEIGHT - 1) {}
                text.impact-ref x="12" y="16" { "BUSINESS IMPACT" }
                @for (line, text) in wrap(impact).iter().enumerate() {
                    text.impact-label x="12" y=(32 + line as u32 * 13) { (text) }
                }
            }
        }
    }
}

/// An arrow from the box at `from` to the box at `to`: straight within a
/// row, or down and back to the start of the next row.
fn connector(from: (u32, u32), to: (u32, u32)) -> Markup {
    let (fx, fy) = from;
    let (tx, ty) = to;
    if fy == ty {
        let y = fy + HEIGHT / 2;
        let start = fx + WIDTH + 3;
        let end = tx - 3;
        html! {
            line.arrow x1=(start) y1=(y) x2=(end - 6) y2=(y) {}
            polygon.arrowhead points={
                (end) "," (y) " " (end - 7) "," (y - 4) " " (end - 7) "," (y + 4)
            } {}
        }
    } else {
        let x = fx + WIDTH / 2;
        let middle = fy + HEIGHT + ROW_GAP / 2;
        let target = tx + WIDTH / 2;
        let end = ty - 3;
        html! {
            path.arrow fill="none" d={
                "M" (x) " " (fy + HEIGHT + 3) " V" (middle) " H" (target) " V" (end - 6)
            } {}
            polygon.arrowhead points={
                (target) "," (end) " " (target - 4) "," (end - 7) " " (target + 4) "," (end - 7)
            } {}
        }
    }
}

/// Breaks `text` into at most [`LINES`] lines of about [`LINE`] characters,
/// ending with an ellipsis if it doesn't fit.
pub(crate) fn wrap(text: &str) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    let mut current = String::new();
    for word in text.split_whitespace() {
        let word: String = if word.chars().count() > LINE {
            word.chars().take(LINE - 1).chain(['…']).collect()
        } else {
            word.to_owned()
        };
        if current.is_empty() {
            current = word;
        } else if current.chars().count() + 1 + word.chars().count() <= LINE {
            current.push(' ');
            current.push_str(&word);
        } else {
            lines.push(std::mem::replace(&mut current, word));
        }
    }
    if !current.is_empty() {
        lines.push(current);
    }
    if lines.len() > LINES {
        lines.truncate(LINES);
        let last = &mut lines[LINES - 1];
        while last.chars().count() > LINE - 1 {
            last.pop();
        }
        let trimmed = last.trim_end().trim_end_matches('…').to_owned();
        *last = format!("{trimmed}…");
    }
    lines
}

fn severity_class(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "accent-critical",
        Severity::High => "accent-high",
        Severity::Medium => "accent-medium",
        Severity::Low => "accent-low",
        Severity::None => "accent-info",
    }
}

fn severity_name(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "Critical",
        Severity::High => "High",
        Severity::Medium => "Medium",
        Severity::Low => "Low",
        Severity::None => "Info",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn titles_wrap_into_two_lines_and_end_with_an_ellipsis() {
        assert_eq!(wrap("Short title"), ["Short title"]);
        let long =
            wrap("Payment secret key exposed in the JavaScript bundle served to every visitor");
        assert_eq!(long.len(), 2);
        assert!(long.iter().all(|line| line.chars().count() <= LINE));
        assert!(long[1].ends_with('…'));
        let unbroken = wrap("averyveryveryverylongwordwithoutanyspaces");
        assert!(unbroken[0].ends_with('…'));
    }

    #[test]
    fn a_long_chain_wraps_onto_rows_and_labels_are_escaped() {
        let nodes: Vec<Node<'_>> = (1..=5)
            .map(|n| Node {
                reference: format!("F-0{n}"),
                title: "<script>alert(1)</script> & co",
                severity: Severity::High,
            })
            .collect();
        let svg = chain(&nodes, "Data \"theft\"", Severity::Critical).into_string();
        assert!(svg.contains("viewBox=\"0 0 678 146\""), "{svg}");
        assert!(!svg.contains("<script>"));
        assert!(svg.contains("&lt;script&gt;"));
        assert!(svg.contains("BUSINESS IMPACT"));
        // Five arrows: four within rows, one down to the next row.
        assert_eq!(svg.matches("class=\"arrowhead\"").count(), 5);
        assert!(svg.contains("<path"));
        assert!(
            !svg.contains(" id="),
            "no IDs that two diagrams could share"
        );
        // Inside SVG, the HTML parser closes only what is closed explicitly.
        for shape in ["rect", "line", "polygon", "path"] {
            assert_eq!(
                svg.matches(&format!("<{shape} ")).count(),
                svg.matches(&format!("</{shape}>")).count(),
                "{shape}"
            );
        }
    }
}
