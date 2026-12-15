//! How the program looks in a terminal: colours, a spinner, prompts.
//!
//! Colours are left out when the output isn't a terminal, or when `NO_COLOR`
//! is set.

use std::io::{self, IsTerminal, Write};
use std::time::Duration;

use anstyle::{AnsiColor, Effects, Style};
use caliper_core::cvss::Severity;
use indicatif::{ProgressBar, ProgressDrawTarget, ProgressStyle};

pub const BOLD: Style = Style::new().effects(Effects::BOLD);
pub const DIM: Style = Style::new().effects(Effects::DIMMED);
pub const GREEN: Style = AnsiColor::Green.on_default();
pub const YELLOW: Style = AnsiColor::Yellow.on_default();
pub const RED: Style = AnsiColor::Red.on_default();
pub const CYAN: Style = AnsiColor::Cyan.on_default();

/// Whether to colour text, decided once for standard output.
#[derive(Debug, Clone, Copy)]
pub struct Paint {
    color: bool,
}

impl Paint {
    pub fn auto() -> Self {
        let choice = anstream::AutoStream::choice(&io::stdout());
        Self {
            color: choice != anstream::ColorChoice::Never,
        }
    }

    #[cfg(test)]
    pub fn none() -> Self {
        Self { color: false }
    }

    pub fn paint(self, style: Style, text: &str) -> String {
        if self.color {
            format!("{}{text}{}", style.render(), style.render_reset())
        } else {
            text.to_owned()
        }
    }

    /// Wraps plain `text` to `width` columns, then paints each line so ANSI
    /// escape codes are never counted as visible characters.
    pub fn paint_wrapped(self, style: Style, text: &str, width: usize, indent: usize) -> String {
        let pad = " ".repeat(indent);
        wrap(text, width, 0)
            .split('\n')
            .map(|line| self.paint(style, line))
            .collect::<Vec<_>>()
            .join(&format!("\n{pad}"))
    }

    /// A severity in capitals and its colour, such as `HIGH`.
    pub fn severity(self, severity: Severity) -> String {
        let (label, style) = match severity {
            Severity::Critical => ("CRITICAL", RED.effects(Effects::BOLD)),
            Severity::High => ("HIGH", RED),
            Severity::Medium => ("MEDIUM", YELLOW),
            Severity::Low => ("LOW", CYAN),
            Severity::None => ("INFO", DIM),
        };
        self.paint(style, &format!("{label:<8}"))
    }
}

/// Removes control characters. Much of this text comes from scanned systems,
/// which could otherwise use them to take over the terminal.
pub fn clean(text: &str) -> String {
    text.chars()
        .filter(|c| *c == '\n' || !c.is_control())
        .collect()
}

/// Wraps `text` to `width` columns, indenting the lines after the first.
pub fn wrap(text: &str, width: usize, indent: usize) -> String {
    let mut lines = Vec::new();
    let mut line = String::new();
    for word in text.split_whitespace() {
        let length = line.chars().count();
        if length > 0 && length + 1 + word.chars().count() > width {
            lines.push(std::mem::take(&mut line));
        }
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(word);
    }
    lines.push(line);
    lines.join(&format!("\n{}", " ".repeat(indent)))
}

/// The width to wrap text to.
pub fn width() -> usize {
    let columns = console::Term::stdout()
        .size_checked()
        .map(|(_, columns)| columns);
    usize::from(columns.unwrap_or(100)).clamp(60, 110)
}

pub fn success(message: &str) {
    let paint = Paint::auto();
    anstream::println!("{} {}", paint.paint(GREEN, "✔"), clean(message));
}

pub fn warning(message: &str) {
    let paint = Paint::auto();
    anstream::eprintln!("{} {}", paint.paint(YELLOW, "!"), clean(message));
}

pub fn error(message: &str) {
    let paint = Paint::auto();
    let label = paint.paint(RED.effects(Effects::BOLD), "error:");
    anstream::eprintln!("{label} {}", clean(message));
}

/// Asks a question. `None` if the answer is empty, or nothing can be read.
pub fn ask(question: &str) -> Option<String> {
    let paint = Paint::auto();
    anstream::print!(
        "{} {} {} ",
        paint.paint(CYAN, "?"),
        question,
        paint.paint(DIM, "›")
    );
    io::stdout().flush().ok()?;
    let mut answer = String::new();
    io::stdin().read_line(&mut answer).ok()?;
    Some(answer.trim().to_owned()).filter(|answer| !answer.is_empty())
}

pub fn is_interactive() -> bool {
    io::stdin().is_terminal()
}

/// A spinner with a timer, so a long scan never looks frozen. It draws
/// nothing when standard error isn't a terminal.
pub struct Spinner(ProgressBar);

impl Spinner {
    pub fn start(message: &str) -> Self {
        let bar = ProgressBar::with_draw_target(None, ProgressDrawTarget::stderr());
        let style = ProgressStyle::with_template("{spinner:.cyan} {msg} {elapsed:.dim}")
            .expect("the template is valid")
            .tick_chars("⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏ ");
        bar.set_style(style);
        bar.set_message(clean(message));
        bar.enable_steady_tick(Duration::from_millis(100));
        Self(bar)
    }

    pub fn update(&self, message: &str) {
        self.0.set_message(clean(message));
    }

    /// Prints a line above the spinner.
    pub fn println(&self, line: &str) {
        self.0.println(clean(line));
    }

    pub fn elapsed(&self) -> Duration {
        self.0.elapsed()
    }

    pub fn finish(self) {
        self.0.finish_and_clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_text_is_wrapped_and_indented() {
        let text = "one two three four five six seven";
        assert_eq!(wrap(text, 13, 2), "one two three\n  four five six\n  seven");
        assert_eq!(wrap("", 10, 2), "");
        assert_eq!(
            wrap("unbreakable-long-word x", 5, 0),
            "unbreakable-long-word\nx"
        );
    }

    #[test]
    fn plain_paint_adds_nothing() {
        assert_eq!(Paint::none().paint(RED, "x"), "x");
        assert_eq!(Paint::none().severity(Severity::High), "HIGH    ");
    }

    #[test]
    fn paint_wrapped_does_not_count_ansi_codes_as_width() {
        let colored = Paint { color: true };
        let plain = Paint::none();
        let text = "one two three four five six";
        let got = colored.paint_wrapped(DIM, text, 13, 2);
        let expected_lines: Vec<_> = plain
            .paint_wrapped(DIM, text, 13, 2)
            .lines()
            .map(str::to_owned)
            .collect();
        let stripped_lines: Vec<_> = got
            .lines()
            .map(|line| {
                line.replace(&DIM.render().to_string(), "")
                    .replace(&DIM.render_reset().to_string(), "")
            })
            .collect();
        assert_eq!(stripped_lines, expected_lines);
    }
}
