use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use std::{env, fs, io, thread};

use caliper_core::write_atomically;
use thiserror::Error;
use url::Url;

const TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, Error)]
pub enum PdfError {
    #[error(
        "PDF export needs Microsoft Edge, Google Chrome or Chromium; install one, or set CALIPER_BROWSER to its path"
    )]
    NoBrowser,
    #[error("could not run {browser}")]
    Launch { browser: PathBuf, source: io::Error },
    #[error("the browser took too long to create the PDF")]
    TimedOut,
    #[error("the browser did not create a PDF")]
    NoOutput,
    #[error("could not read or write a file during PDF export")]
    Io(#[from] io::Error),
}

/// Prints an HTML report to a PDF with an installed browser.
///
/// Blocks until the browser finishes, so async callers should run it on a
/// blocking thread.
pub fn export_pdf(html: &str, output: &Path) -> Result<(), PdfError> {
    let browser = find_browser().ok_or(PdfError::NoBrowser)?;
    let directory = tempfile::tempdir()?;
    let page = directory.path().join("report.html");
    let pdf = directory.path().join("report.pdf");
    fs::write(&page, html)?;
    let page = Url::from_file_path(&page).map_err(|()| PdfError::NoOutput)?;

    let mut child = Command::new(&browser)
        .args(["--headless", "--disable-gpu", "--disable-extensions"])
        .args(["--no-first-run", "--no-pdf-header-footer"])
        .arg(path_flag("--print-to-pdf=", &pdf))
        // A separate profile, so a browser that is already open can't take over.
        .arg(path_flag(
            "--user-data-dir=",
            &directory.path().join("profile"),
        ))
        .arg(page.as_str())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|source| PdfError::Launch { browser, source })?;

    let deadline = Instant::now() + TIMEOUT;
    while child.try_wait()?.is_none() {
        if Instant::now() > deadline {
            child.kill()?;
            child.wait()?;
            return Err(PdfError::TimedOut);
        }
        thread::sleep(Duration::from_millis(50));
    }

    let bytes = fs::read(&pdf).map_err(|_| PdfError::NoOutput)?;
    if !bytes.starts_with(b"%PDF-") {
        return Err(PdfError::NoOutput);
    }
    write_atomically(output, &bytes)?;
    Ok(())
}

fn path_flag(name: &str, path: &Path) -> OsString {
    let mut flag = OsString::from(name);
    flag.push(path);
    flag
}

fn find_browser() -> Option<PathBuf> {
    if let Some(path) = env::var_os("CALIPER_BROWSER").filter(|path| !path.is_empty()) {
        return Some(path.into());
    }

    let mut candidates = Vec::new();
    for variable in ["ProgramFiles(x86)", "ProgramFiles", "LocalAppData"] {
        if let Some(root) = env::var_os(variable).map(PathBuf::from) {
            candidates.push(root.join(r"Microsoft\Edge\Application\msedge.exe"));
            candidates.push(root.join(r"Google\Chrome\Application\chrome.exe"));
        }
    }
    candidates.extend(
        [
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
            "/Applications/Chromium.app/Contents/MacOS/Chromium",
        ]
        .map(PathBuf::from),
    );
    for directory in env::split_paths(&env::var_os("PATH").unwrap_or_default()) {
        candidates.extend(
            [
                "google-chrome",
                "google-chrome-stable",
                "chromium",
                "chromium-browser",
                "microsoft-edge",
                "msedge",
                "chrome",
            ]
            .map(|name| directory.join(format!("{name}{}", env::consts::EXE_SUFFIX))),
        );
    }
    candidates.into_iter().find(|path| path.is_file())
}
