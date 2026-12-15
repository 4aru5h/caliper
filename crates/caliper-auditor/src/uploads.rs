//! Forms that accept files.
//!
//! What a server does with an uploaded file can't be checked without
//! uploading one, which Caliper never does. So these are pointed out for the
//! auditor to test by hand, and reported without a score.

use caliper_core::{Check, Evidence, Finding, ResourceKind, ScanSnapshot, ScanTarget};

pub struct FileUploadCheck;

impl Check for FileUploadCheck {
    fn id(&self) -> &'static str {
        "forms.file-upload"
    }

    fn run(&self, target: &ScanTarget, scan: &ScanSnapshot) -> Vec<Finding> {
        let mut evidence: Vec<Evidence> = Vec::new();
        let pages = scan.pages.iter().filter(|page| {
            page.kind == ResourceKind::Document && (200..300).contains(&page.status)
        });
        for page in pages {
            for form in &page.forms {
                if !target.in_scope(&form.action) {
                    continue;
                }
                let fields: Vec<String> = form
                    .inputs
                    .iter()
                    .filter(|input| input.kind.eq_ignore_ascii_case("file"))
                    .map(|input| match &input.name {
                        Some(name) => format!("`{name}`"),
                        None => "an unnamed field".to_owned(),
                    })
                    .collect();
                if fields.is_empty() {
                    continue;
                }
                let item = Evidence::automated(
                    page.url.clone(),
                    format!(
                        "Form sending to `{}` accepts files in {}",
                        form.action,
                        fields.join(", ")
                    ),
                );
                if !evidence.contains(&item) {
                    evidence.push(item);
                }
            }
        }
        if evidence.is_empty() {
            return Vec::new();
        }
        let mut finding = Finding::automated(
            self.id(),
            None,
            "File upload forms need to be tested by hand",
        );
        finding.description = "The site has forms that accept files. Upload handling is one of \
             the most common ways websites are taken over: a server that stores a script with the \
             wrong file ending, or in a public folder, may run it. Caliper doesn't upload \
             anything, so it can't tell whether these forms are safe."
            .to_owned();
        finding.remediation = "With permission, test each form by hand: try a file whose content \
             doesn't match its ending, such as a text file named `test.php`, `test.phtml` or \
             `test.svg`, and see whether it is accepted and where it can be opened afterwards. The \
             server should check the content of each file, rename it, store it outside the public \
             folder or where scripts can't run, and limit its size. If a test shows a problem, \
             record it with `caliper add`."
            .to_owned();
        finding.cwe = Some(434);
        finding.evidence = evidence;
        vec![finding]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use caliper_core::{Authorization, CrawledPage, Form, FormInput};
    use chrono::Utc;
    use url::Url;

    #[test]
    fn points_out_upload_forms_on_the_site() {
        let target = ScanTarget::new(
            Url::parse("https://example.com/").unwrap(),
            Authorization::now("Test", None).unwrap(),
        )
        .unwrap();
        let form = |action: &str, kind: &str| Form {
            action: Url::parse(action).unwrap(),
            method: "POST".into(),
            inputs: vec![FormInput {
                name: Some("cv".into()),
                kind: kind.into(),
                autocomplete: None,
            }],
        };
        let page = CrawledPage {
            url: Url::parse("https://example.com/careers").unwrap(),
            status: 200,
            kind: ResourceKind::Document,
            headers: Vec::new(),
            body: String::new(),
            title: None,
            forms: vec![
                form("https://example.com/apply", "file"),
                form("https://example.com/search", "text"),
                form("https://forms.other.example/submit", "file"),
            ],
            subresources: Vec::new(),
        };
        let scan = ScanSnapshot {
            started_at: Utc::now(),
            finished_at: Utc::now(),
            pages: vec![page],
            tls: None,
            cors_probed: false,
            coverage_warnings: Vec::new(),
            software: Vec::new(),
        };
        let findings = FileUploadCheck.run(&target, &scan);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].evidence.len(), 1);
        assert!(findings[0].evidence[0].detail.contains("`cv`"));
        assert_eq!(findings[0].cvss, None);
    }
}
