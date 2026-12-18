//! The agency's branding: who prepares the reports, how to reach them, and
//! their logo. Kept in `profile.toml` in Caliper's data folder, and copied
//! into each new project's report settings.
//!
//! The file is a small subset of TOML (`key = "value"` lines), written and
//! read here, so it needs no parser beyond these few lines. It holds no
//! secrets.

use std::path::{Path, PathBuf};

use caliper_core::{ReportSettings, write_atomically};

/// The agency's branding for reports.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Profile {
    pub prepared_by: String,
    pub contact: String,
    /// A PNG, JPEG or SVG as a `data:` URL, as reports embed it.
    pub logo: Option<String>,
}

/// Where the profile is kept: `profile.toml` in Caliper's data folder
/// (`CALIPER_DATA_DIR` if set).
pub fn path() -> PathBuf {
    caliper_auditor::wordpress::data_dir().join("profile.toml")
}

impl Profile {
    /// The saved profile, if there is one that reads.
    pub fn load() -> Option<Self> {
        Self::load_from(&path()).ok().flatten()
    }

    /// The profile at `path`. `None` if there is no file.
    pub fn load_from(path: &Path) -> Result<Option<Self>, String> {
        match std::fs::read_to_string(path) {
            Ok(text) => Self::from_toml(&text)
                .map(Some)
                .map_err(|error| format!("{}: {error}", path.display())),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(format!("could not read {}: {error}", path.display())),
        }
    }

    pub fn save_to(&self, path: &Path) -> Result<(), String> {
        if let Some(folder) = path.parent() {
            std::fs::create_dir_all(folder)
                .map_err(|error| format!("could not create {}: {error}", folder.display()))?;
        }
        write_atomically(path, self.to_toml().as_bytes())
            .map_err(|error| format!("could not write {}: {error}", path.display()))
    }

    /// Removes the profile at `path`. Returns whether there was one.
    pub fn clear(path: &Path) -> Result<bool, String> {
        match std::fs::remove_file(path) {
            Ok(()) => Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(format!("could not remove {}: {error}", path.display())),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.prepared_by.trim().is_empty() && self.contact.trim().is_empty() && self.logo.is_none()
    }

    /// Fills the blank report settings of a new project.
    pub fn apply(&self, report: &mut ReportSettings) {
        if report.prepared_by.trim().is_empty() {
            report.prepared_by = self.prepared_by.trim().to_owned();
        }
        if report.contact.trim().is_empty() {
            report.contact = self.contact.trim().to_owned();
        }
        if report.logo.is_none() {
            report.logo = self.logo.clone();
        }
    }

    pub fn to_toml(&self) -> String {
        let mut text = String::from("# Caliper report branding, written by `caliper config`.\n");
        for (key, value) in [
            ("prepared_by", Some(self.prepared_by.as_str())),
            ("contact", Some(self.contact.as_str())),
            ("logo", self.logo.as_deref()),
        ] {
            if let Some(value) = value.filter(|value| !value.is_empty()) {
                text.push_str(&format!("{key} = \"{}\"\n", escape(value)));
            }
        }
        text
    }

    pub fn from_toml(text: &str) -> Result<Self, String> {
        let mut profile = Self::default();
        for (number, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let fail = |why: &str| format!("line {}: {why}", number + 1);
            let (key, value) = line
                .split_once('=')
                .ok_or_else(|| fail("expected key = \"value\""))?;
            let value = value.trim();
            let quoted = value
                .strip_prefix('"')
                .and_then(|value| value.strip_suffix('"'))
                .filter(|_| value.len() >= 2)
                .ok_or_else(|| fail("the value must be in double quotes"))?;
            let value = unescape(quoted).ok_or_else(|| fail("a backslash escape isn't valid"))?;
            match key.trim() {
                "prepared_by" => profile.prepared_by = value,
                "contact" => profile.contact = value,
                "logo" => {
                    if caliper_reporter::logo_size(&value).is_none() {
                        return Err(fail("the logo isn't a PNG, JPEG or SVG data URL"));
                    }
                    profile.logo = Some(value);
                }
                // Written by a later version, perhaps.
                _ => {}
            }
        }
        Ok(profile)
    }
}

/// Reads an image file as a logo reports can show.
pub fn logo_from_file(path: &Path) -> Result<String, String> {
    let size = std::fs::metadata(path)
        .map_err(|error| format!("could not read {}: {error}", path.display()))?
        .len();
    if size > caliper_reporter::MAX_LOGO_BYTES as u64 {
        return Err(format!(
            "{} is {} KB; the most a report embeds is {} KB",
            path.display(),
            size / 1024,
            caliper_reporter::MAX_LOGO_BYTES / 1024
        ));
    }
    let bytes = std::fs::read(path)
        .map_err(|error| format!("could not read {}: {error}", path.display()))?;
    caliper_reporter::logo_from_bytes(&bytes)
        .map_err(|error| format!("{}: {error}", path.display()))
}

fn escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04X}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn unescape(value: &str) -> Option<String> {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next()? {
                '\\' => out.push('\\'),
                '"' => out.push('"'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'u' => {
                    let hex: String = chars.by_ref().take(4).collect();
                    let code = u32::from_str_radix(&hex, 16)
                        .ok()
                        .filter(|_| hex.len() == 4)?;
                    out.push(char::from_u32(code)?);
                }
                _ => return None,
            },
            // An unescaped quote would have ended the string.
            '"' => return None,
            c => out.push(c),
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PNG: &[u8] = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR";

    #[test]
    fn a_profile_survives_saving_and_reading() {
        let folder = tempfile::tempdir().unwrap();
        let file = folder.path().join("nested").join("profile.toml");
        assert_eq!(Profile::load_from(&file).unwrap(), None);

        let profile = Profile {
            prepared_by: "Northlight \"Security\" \\ Co".into(),
            contact: "reports@northlight.example\nWhatsApp +91 98200 00000".into(),
            logo: Some(caliper_reporter::logo_from_bytes(PNG).unwrap()),
        };
        profile.save_to(&file).unwrap();
        assert_eq!(Profile::load_from(&file).unwrap(), Some(profile));
        assert!(Profile::clear(&file).unwrap());
        assert!(!Profile::clear(&file).unwrap());
    }

    #[test]
    fn a_broken_file_is_refused_with_its_line() {
        let error = Profile::from_toml("prepared_by = unquoted").unwrap_err();
        assert!(error.contains("line 1"), "{error}");
        assert!(Profile::from_toml("contact = \"bad \\q escape\"").is_err());
        assert!(Profile::from_toml("logo = \"https://example.com/logo.png\"").is_err());
        let later = Profile::from_toml("# comment\n\nfuture_key = \"x\"\ncontact = \"a\"").unwrap();
        assert_eq!(later.contact, "a");
    }

    #[test]
    fn logos_are_checked_by_their_contents() {
        let folder = tempfile::tempdir().unwrap();
        let write = |name: &str, bytes: &[u8]| {
            let path = folder.path().join(name);
            std::fs::write(&path, bytes).unwrap();
            path
        };
        assert!(
            logo_from_file(&write("logo.png", PNG))
                .unwrap()
                .starts_with("data:image/png;base64,")
        );
        let svg = write(
            "logo.svg",
            b"<svg xmlns=\"http://www.w3.org/2000/svg\"><rect/></svg>",
        );
        assert!(
            logo_from_file(&svg)
                .unwrap()
                .starts_with("data:image/svg+xml;base64,")
        );
        let hostile = write("x.svg", b"<svg><script>alert(1)</script></svg>");
        assert!(logo_from_file(&hostile).is_err());
        assert!(logo_from_file(&write("notes.png", b"not an image")).is_err());
        let huge = write("huge.png", &[PNG, &vec![0; 600 * 1024]].concat());
        assert!(logo_from_file(&huge).unwrap_err().contains("KB"));
    }

    #[test]
    fn a_new_project_takes_the_blanks_from_the_profile() {
        let profile = Profile {
            prepared_by: "Northlight Security".into(),
            contact: "reports@northlight.example".into(),
            logo: None,
        };
        let mut report = ReportSettings {
            contact: "kept@client.example".into(),
            ..ReportSettings::default()
        };
        profile.apply(&mut report);
        assert_eq!(report.prepared_by, "Northlight Security");
        assert_eq!(report.contact, "kept@client.example", "what's set stays");
    }
}
