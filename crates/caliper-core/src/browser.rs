//! Finds an installed Chromium-based browser: Microsoft Edge, Google Chrome
//! or Chromium. PDF export prints with it, and `--deep` scans open pages in
//! it, so both use the same one.

use std::env;
use std::path::PathBuf;

/// The browser to use: `CALIPER_BROWSER` if set, else the first one found in
/// the usual places and on `PATH`.
pub fn find_browser() -> Option<PathBuf> {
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
