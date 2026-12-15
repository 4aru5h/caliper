//! Findings the auditor writes or rewords, such as one verified by hand.

use caliper_core::cvss::BaseVector;
use caliper_core::{AssessmentProject, Evidence, Finding, Location, Source, Status};
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ManualError {
    #[error("a finding needs a title")]
    BlankTitle,
    #[error(
        "\"{0}\" is not a valid CVSS 3.1 vector, such as CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    )]
    Vector(String),
    #[error("\"{0}\" is not a web address, DNS record or port")]
    Location(String),
    #[error("evidence needs a place, such as the page where it was seen")]
    DetailWithoutPlace,
    #[error("there is no finding {0}")]
    NoSuchFinding(String),
    #[error("only findings added by hand can be deleted; dismiss the others instead")]
    NotManual,
}

/// What the auditor writes about a finding.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FindingText {
    pub title: String,
    pub description: String,
    pub remediation: String,
    /// Blank for an informational finding.
    pub vector: String,
    /// A web address, `dns:example.com?type=TXT` or `tcp://192.168.1.5:445`.
    /// Blank if it applies to the whole project.
    pub location: String,
    /// What was seen there.
    pub detail: String,
    pub references: Vec<String>,
    pub cwe: Option<u32>,
}

impl FindingText {
    /// The text of an existing finding, for editing.
    pub fn of(finding: &Finding) -> Self {
        let manual = finding.evidence.iter().find(|item| item.manual);
        Self {
            title: finding.title.clone(),
            description: finding.description.clone(),
            remediation: finding.remediation.clone(),
            vector: finding
                .cvss
                .map(|vector| vector.to_string())
                .unwrap_or_default(),
            location: manual
                .map(|item| item.location.to_string())
                .unwrap_or_default(),
            detail: manual.map(|item| item.detail.clone()).unwrap_or_default(),
            references: finding.references.clone(),
            cwe: finding.cwe,
        }
    }

    /// Parses the score, so that a form can show it while it is typed.
    pub fn parsed_vector(&self) -> Result<Option<BaseVector>, ManualError> {
        let text = self.vector.trim();
        if text.is_empty() {
            return Ok(None);
        }
        // People often paste the vector without its prefix.
        let full = if text.starts_with("CVSS:") {
            text.to_owned()
        } else {
            format!("CVSS:3.1/{text}")
        };
        full.parse()
            .map(Some)
            .map_err(|_| ManualError::Vector(text.to_owned()))
    }

    fn parsed_location(&self) -> Result<Option<Location>, ManualError> {
        let text = self.location.trim();
        if text.is_empty() {
            if self.detail.trim().is_empty() {
                return Ok(None);
            }
            return Err(ManualError::DetailWithoutPlace);
        }
        if let Ok(location) = text.parse::<Location>() {
            return Ok(Some(location));
        }
        format!("https://{text}")
            .parse::<Location>()
            .map(Some)
            .map_err(|_| ManualError::Location(text.to_owned()))
    }

    fn apply(&self, finding: &mut Finding) -> Result<(), ManualError> {
        let title = self.title.trim();
        if title.is_empty() {
            return Err(ManualError::BlankTitle);
        }
        let vector = self.parsed_vector()?;
        let location = self.parsed_location()?;
        finding.title = title.to_owned();
        finding.description = self.description.trim().to_owned();
        finding.remediation = self.remediation.trim().to_owned();
        finding.cvss = vector;
        finding.cwe = self.cwe;
        finding.references = self
            .references
            .iter()
            .map(|reference| reference.trim().to_owned())
            .filter(|reference| !reference.is_empty())
            .collect();
        finding.evidence.retain(|item| !item.manual);
        if let Some(location) = location {
            let detail = match self.detail.trim() {
                "" => "Verified by hand".to_owned(),
                detail => detail.to_owned(),
            };
            finding.evidence.push(Evidence::manual(location, detail));
        }
        Ok(())
    }
}

/// Adds a finding verified by hand, marked as confirmed, and returns its ID.
pub fn add(project: &mut AssessmentProject, text: &FindingText) -> Result<String, ManualError> {
    // Checked first, so that a mistake leaves no blank finding behind.
    let mut draft = Finding::automated("draft", None, "draft");
    text.apply(&mut draft)?;
    let finding = project.add_manual_finding(text.title.trim());
    text.apply(finding)?;
    finding.status = Status::Confirmed;
    Ok(finding.id.clone())
}

/// Rewrites a finding. One from a check is then kept as written, instead of
/// being replaced by the next scan.
pub fn edit(
    project: &mut AssessmentProject,
    id: &str,
    text: &FindingText,
) -> Result<(), ManualError> {
    let finding = project
        .findings
        .iter_mut()
        .find(|finding| finding.id == id)
        .ok_or_else(|| ManualError::NoSuchFinding(id.to_owned()))?;
    let mut edited = finding.clone();
    text.apply(&mut edited)?;
    if edited.source != Source::Manual {
        edited.edited = true;
    }
    *finding = edited;
    Ok(())
}

/// Deletes a finding that was added by hand.
pub fn remove(project: &mut AssessmentProject, id: &str) -> Result<Finding, ManualError> {
    let index = project
        .findings
        .iter()
        .position(|finding| finding.id == id)
        .ok_or_else(|| ManualError::NoSuchFinding(id.to_owned()))?;
    if project.findings[index].source != Source::Manual {
        return Err(ManualError::NotManual);
    }
    Ok(project.findings.remove(index))
}

#[cfg(test)]
mod tests {
    use super::*;
    use caliper_core::cvss::Severity;

    fn upload() -> FindingText {
        FindingText {
            title: "Unrestricted file upload on the careers page".into(),
            description: "The CV upload accepts .php files, which the server runs.".into(),
            remediation: "Check the content of uploads and store them outside the web folder."
                .into(),
            vector: "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:N".into(),
            location: "https://example.com/careers".into(),
            detail: "Uploaded test.php and opened it at /uploads/test.php".into(),
            references: vec!["https://cwe.mitre.org/data/definitions/434.html".into()],
            cwe: Some(434),
        }
    }

    #[test]
    fn adds_edits_and_removes_a_finding_verified_by_hand() {
        let mut project = AssessmentProject::empty("Assessment", "Client");
        let id = add(&mut project, &upload()).unwrap();
        let finding = &project.findings[0];
        assert_eq!(finding.id, id);
        assert_eq!(finding.status, Status::Confirmed);
        assert_eq!(finding.source, Source::Manual);
        assert_eq!(finding.score().to_string(), "8.2");
        assert_eq!(finding.severity(), Severity::High);
        assert!(finding.evidence[0].manual);

        let mut text = FindingText::of(finding);
        assert_eq!(text.vector, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:N");
        text.vector.clear();
        edit(&mut project, &id, &text).unwrap();
        assert_eq!(project.findings[0].cvss, None);

        remove(&mut project, &id).unwrap();
        assert!(project.findings.is_empty());
    }

    #[test]
    fn refuses_mistakes_without_changing_anything() {
        let mut project = AssessmentProject::empty("Assessment", "Client");
        let bad_vector = FindingText {
            vector: "AV:N/AC:Q".into(),
            ..upload()
        };
        assert!(matches!(
            add(&mut project, &bad_vector),
            Err(ManualError::Vector(_))
        ));
        let no_title = FindingText {
            title: "  ".into(),
            ..upload()
        };
        assert_eq!(add(&mut project, &no_title), Err(ManualError::BlankTitle));
        let no_place = FindingText {
            location: String::new(),
            ..upload()
        };
        assert_eq!(
            add(&mut project, &no_place),
            Err(ManualError::DetailWithoutPlace)
        );
        assert!(project.findings.is_empty());
    }

    #[test]
    fn findings_from_checks_can_be_reworded_but_not_deleted() {
        let mut project = AssessmentProject::empty("Assessment", "Client");
        project
            .findings
            .push(Finding::automated("headers.csp", None, "No CSP"));
        let mut text = FindingText::of(&project.findings[0]);
        text.title = "No Content Security Policy".into();
        edit(&mut project, "headers.csp", &text).unwrap();
        assert!(project.findings[0].edited);
        assert_eq!(
            remove(&mut project, "headers.csp"),
            Err(ManualError::NotManual)
        );
    }
}
