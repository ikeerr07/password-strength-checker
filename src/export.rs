use std::{fmt, io, io::Write, path::Path, str::FromStr};

use serde::Serialize;

use crate::{reporting, PasswordAnalysis, PolicyResult, PolicyStatus};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ExportFormat {
    #[default]
    Json,
    Csv,
    Html,
    Pdf,
    Markdown,
}

impl ExportFormat {
    pub const ALL: [Self; 5] = [Self::Json, Self::Csv, Self::Html, Self::Pdf, Self::Markdown];

    pub fn extension(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Csv => "csv",
            Self::Html => "html",
            Self::Pdf => "pdf",
            Self::Markdown => "md",
        }
    }
}

impl fmt::Display for ExportFormat {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Json => "JSON",
            Self::Csv => "CSV",
            Self::Html => "HTML",
            Self::Pdf => "PDF",
            Self::Markdown => "Markdown",
        })
    }
}

impl FromStr for ExportFormat {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "json" => Ok(Self::Json),
            "csv" => Ok(Self::Csv),
            "html" => Ok(Self::Html),
            "pdf" => Ok(Self::Pdf),
            "md" | "markdown" => Ok(Self::Markdown),
            _ => Err("Expected format: json, csv, html, pdf or markdown."),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BreachStatus {
    Skipped,
    Found,
    NoMatch,
    Unavailable,
}

impl BreachStatus {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Skipped => "Not checked",
            Self::Found => "Found in known breaches",
            Self::NoMatch => "No match in dataset",
            Self::Unavailable => "Unavailable",
        }
    }
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ReportPolicyStatus {
    NotChecked,
    Passed,
    Failed,
    Incomplete,
}

impl ReportPolicyStatus {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::NotChecked => "Not checked",
            Self::Passed => "Passed",
            Self::Failed => "Failed",
            Self::Incomplete => "Incomplete",
        }
    }
}

/// Allowlisted report data. The renderer never receives the input password,
/// hashes or personal details.
#[derive(Serialize)]
pub struct AuditReport {
    pub(crate) schema_version: u32,
    pub(crate) score: usize,
    pub(crate) strength: String,
    pub(crate) adjusted_entropy_bits: f64,
    pub(crate) pattern_count: usize,
    pub(crate) patterns: Vec<&'static str>,
    pub(crate) breach_status: BreachStatus,
    pub(crate) policy_status: ReportPolicyStatus,
    pub(crate) recommendation_count: usize,
    pub(crate) recommendations: Vec<&'static str>,
}

impl AuditReport {
    pub fn new(
        analysis: &PasswordAnalysis,
        breach_status: BreachStatus,
        policy: Option<&PolicyResult>,
    ) -> Self {
        let policy_status = match policy.map(|result| &result.status) {
            None => ReportPolicyStatus::NotChecked,
            Some(PolicyStatus::Passed) => ReportPolicyStatus::Passed,
            Some(PolicyStatus::Failed) => ReportPolicyStatus::Failed,
            Some(PolicyStatus::Incomplete) => ReportPolicyStatus::Incomplete,
        };
        Self {
            schema_version: 1,
            score: analysis.security.score,
            strength: analysis.security.status.to_string(),
            adjusted_entropy_bits: analysis.entropy.adjusted_bits,
            pattern_count: analysis.patterns.patterns_detected.len(),
            patterns: analysis
                .patterns
                .patterns_detected
                .iter()
                .map(|rule| rule.label)
                .collect(),
            breach_status,
            policy_status,
            recommendation_count: analysis.security.recommendations.len(),
            recommendations: analysis.security.recommendations.clone(),
        }
    }

    pub fn write_to(&self, format: ExportFormat, mut output: impl Write) -> io::Result<()> {
        reporting::render(self, format, &mut output)?;
        output.flush()
    }

    /// Write a complete report to a new file without overwriting an existing destination.
    pub fn save(&self, format: ExportFormat, path: &Path) -> io::Result<()> {
        let directory = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let mut file = tempfile::NamedTempFile::new_in(directory)?;
        self.write_to(format, file.as_file_mut())?;
        file.persist_noclobber(path).map_err(|error| error.error)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{evaluate_with_personal_info, PasswordPolicy, PersonalInfo};

    #[test]
    fn renders_all_formats_without_retaining_password_or_personal_details() {
        let password = "FicticioSecreto7!1234";
        let info = PersonalInfo {
            name: "Ficticio".into(),
            ..Default::default()
        };
        let analysis = evaluate_with_personal_info(password, &info);
        let policy: PasswordPolicy = "[password_policy]\nallow_personal_information = false"
            .parse()
            .unwrap();
        let report = AuditReport::new(
            &analysis,
            BreachStatus::NoMatch,
            Some(&policy.evaluate(&analysis)),
        );
        for format in ExportFormat::ALL {
            let mut output = Vec::new();
            report.write_to(format, &mut output).unwrap();
            let text = String::from_utf8_lossy(&output);
            for secret in [
                password,
                info.name.as_str(),
                "34536",
                "345360E33103CEE1B581EC3A38092163A4D2194E",
            ] {
                assert!(!text.contains(secret), "{format} contains private input");
            }
            if format == ExportFormat::Json {
                let object: serde_json::Value = serde_json::from_slice(&output).unwrap();
                assert_eq!(object["breach_status"], "no_match");
                assert_eq!(object["policy_status"], "failed");
                assert_eq!(object["score"], analysis.security.score);
                assert_eq!(
                    object["adjusted_entropy_bits"],
                    analysis.entropy.adjusted_bits
                );
                assert!(object["patterns"]
                    .as_array()
                    .is_some_and(|patterns| !patterns.is_empty()));
                assert_eq!(
                    object["recommendation_count"],
                    analysis.security.recommendations.len()
                );
                assert_eq!(object.as_object().unwrap().len(), 10);
            } else if format == ExportFormat::Csv {
                let mut csv = csv::Reader::from_reader(output.as_slice());
                let headers = csv.headers().unwrap().clone();
                let row = csv.records().next().unwrap().unwrap();
                let field = |key| &row[headers.iter().position(|name| name == key).unwrap()];
                assert_eq!(field("breach_status"), "no_match");
                assert_eq!(field("policy_status"), "failed");
                assert_eq!(field("score"), analysis.security.score.to_string());
                assert_eq!(
                    field("adjusted_entropy_bits"),
                    format!("{:.1}", analysis.entropy.adjusted_bits)
                );
                assert!(field("patterns").contains("Numeric sequences"));
                assert!(field("recommendations").contains("Avoid consecutive digits."));
            } else {
                for label in [
                    "Security score",
                    "Strength",
                    "Adjusted entropy",
                    "Patterns detected",
                    "Breach status",
                    "Policy compliance",
                    "Recommendations",
                    "Failed",
                    "Avoid consecutive digits.",
                ] {
                    assert!(text.contains(label), "{format} is missing {label}");
                }
            }
        }
    }

    #[test]
    fn saving_does_not_replace_an_existing_report_and_reports_io_errors() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("audit.json");
        let report = AuditReport::new(
            &crate::evaluate("Fictional#99"),
            BreachStatus::Skipped,
            None,
        );
        report.save(ExportFormat::Json, &path).unwrap();
        let saved = std::fs::read(&path).unwrap();
        assert_eq!(
            report.save(ExportFormat::Csv, &path).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(std::fs::read(&path).unwrap(), saved);
        assert_eq!(
            report
                .save(
                    ExportFormat::Json,
                    &folder.path().join("missing/report.json")
                )
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
    }

    #[test]
    fn distinguishes_omitted_and_unavailable_breach_checks() {
        for (status, expected) in [
            (BreachStatus::Skipped, "skipped"),
            (BreachStatus::Unavailable, "unavailable"),
        ] {
            let report = AuditReport::new(&crate::evaluate("Fictional#99"), status, None);
            let value = serde_json::to_value(report).unwrap();
            assert_eq!(value["breach_status"], expected);
            assert_eq!(value["policy_status"], "not_checked");
        }
    }
}
