use std::{fmt, fs, path::Path, str::FromStr};

use serde::Deserialize;

use crate::{PasswordAnalysis, PatternType, PersonalInfoResult};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    password_policy: PasswordPolicy,
}

/// Local policy rules. Unspecified minimums are zero and prohibitions are opt-in.
#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PasswordPolicy {
    min_length: u16,
    min_uppercase: u16,
    min_lowercase: u16,
    min_numbers: u16,
    min_symbols: u16,
    allow_common_passwords: bool,
    allow_personal_information: bool,
}

impl Default for PasswordPolicy {
    fn default() -> Self {
        Self {
            min_length: 0,
            min_uppercase: 0,
            min_lowercase: 0,
            min_numbers: 0,
            min_symbols: 0,
            allow_common_passwords: true,
            allow_personal_information: true,
        }
    }
}

impl FromStr for PasswordPolicy {
    type Err = toml::de::Error;

    fn from_str(source: &str) -> Result<Self, Self::Err> {
        toml::from_str::<PolicyFile>(source).map(|config| config.password_policy)
    }
}

impl PasswordPolicy {
    /// Reads a TOML policy file. The error message is ready to show to the user.
    pub fn load(path: &Path) -> Result<Self, String> {
        let config = fs::read_to_string(path)
            .map_err(|error| format!("Could not read the password policy: {error}"))?;
        config.parse().map_err(|error: toml::de::Error| {
            format!("Invalid password policy: {}", error.message())
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum PolicyStatus {
    Passed,
    Failed,
    Incomplete,
}

#[derive(Debug, PartialEq, Eq)]
pub enum PolicyFinding {
    Minimum {
        category: &'static str,
        required: u16,
        found: usize,
    },
    CommonPassword,
    PersonalInformation,
    PersonalInformationUnchecked,
}

#[derive(Debug, PartialEq, Eq)]
pub struct PolicyResult {
    pub status: PolicyStatus,
    pub findings: Vec<PolicyFinding>,
}

impl PasswordPolicy {
    pub fn evaluate(&self, analysis: &PasswordAnalysis) -> PolicyResult {
        let counts = &analysis.complexity.counts;
        let minima = [
            ("characters", self.min_length, analysis.length.count),
            ("uppercase letters", self.min_uppercase, counts.uppercase),
            ("lowercase letters", self.min_lowercase, counts.lowercase),
            ("numeric characters", self.min_numbers, counts.numbers),
            (
                "ASCII punctuation symbols",
                self.min_symbols,
                counts.symbols,
            ),
        ];
        let mut findings: Vec<_> = minima
            .into_iter()
            .filter(|&(_, required, found)| found < usize::from(required))
            .map(|(category, required, found)| PolicyFinding::Minimum {
                category,
                required,
                found,
            })
            .collect();

        if !self.allow_common_passwords
            && analysis
                .patterns
                .patterns_detected
                .iter()
                .any(|rule| matches!(rule.kind, PatternType::Common | PatternType::Leetspeak))
        {
            findings.push(PolicyFinding::CommonPassword);
        }

        let mut incomplete = false;
        if !self.allow_personal_information {
            match &analysis.personal_info {
                PersonalInfoResult::Detected(_) => {
                    findings.push(PolicyFinding::PersonalInformation)
                }
                PersonalInfoResult::Skipped => incomplete = true,
                PersonalInfoResult::NoMatch => {}
            }
        }
        let status = if !findings.is_empty() {
            PolicyStatus::Failed
        } else if incomplete {
            PolicyStatus::Incomplete
        } else {
            PolicyStatus::Passed
        };
        if incomplete {
            findings.push(PolicyFinding::PersonalInformationUnchecked);
        }
        PolicyResult { status, findings }
    }
}

impl fmt::Display for PolicyResult {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let status = match self.status {
            PolicyStatus::Passed => "PASSED",
            PolicyStatus::Failed => "FAILED",
            PolicyStatus::Incomplete => "INCOMPLETE",
        };
        write!(formatter, "Security policy: {status}")?;
        for finding in &self.findings {
            match finding {
                PolicyFinding::Minimum {
                    category,
                    required,
                    found,
                } => {
                    write!(
                        formatter,
                        "\n- Requires at least {required} {category}. Found {found}."
                    )?;
                }
                PolicyFinding::CommonPassword => {
                    write!(formatter, "\n- Common passwords or words are prohibited.")?;
                }
                PolicyFinding::PersonalInformation => {
                    write!(formatter, "\n- Personal information is prohibited.")?;
                }
                PolicyFinding::PersonalInformationUnchecked => {
                    write!(formatter, "\n- Personal information was not checked.")?;
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{evaluate, evaluate_with_personal_info, PersonalInfo};

    fn policy(rules: &str) -> PasswordPolicy {
        format!("[password_policy]\n{rules}").parse().unwrap()
    }

    #[test]
    fn checks_occurrences_and_lists_each_missed_minimum() {
        let result = policy("min_length = 9\nmin_uppercase = 2\nmin_lowercase = 2\nmin_numbers = 2\nmin_symbols = 2")
            .evaluate(&evaluate("Ábñ1٢!"));
        assert_eq!(result.status, PolicyStatus::Failed);
        assert_eq!(
            result.findings,
            [
                PolicyFinding::Minimum {
                    category: "characters",
                    required: 9,
                    found: 6
                },
                PolicyFinding::Minimum {
                    category: "uppercase letters",
                    required: 2,
                    found: 1
                },
                PolicyFinding::Minimum {
                    category: "ASCII punctuation symbols",
                    required: 2,
                    found: 1
                },
            ]
        );
    }

    #[test]
    fn policy_can_fail_for_a_strong_password() {
        let analysis = evaluate("luna cobre tilo musgo");
        let score = analysis.security.score;
        assert!(score >= 80);
        assert_eq!(policy("").evaluate(&analysis).status, PolicyStatus::Passed);
        assert_eq!(
            policy("min_uppercase = 1").evaluate(&analysis).status,
            PolicyStatus::Failed
        );
        assert_eq!(analysis.security.score, score);
    }

    #[test]
    fn distinguishes_personal_matches_from_an_incomplete_check() {
        let policy = policy("allow_personal_information = false");
        let password = "zK9*Xf2!";
        let skipped = policy.evaluate(&evaluate(password));
        assert_eq!(skipped.status, PolicyStatus::Incomplete);
        assert_eq!(
            skipped.findings,
            [PolicyFinding::PersonalInformationUnchecked]
        );

        let mut details = PersonalInfo {
            username: Box::new(String::from("zK9Xf2")).into(),
            ..Default::default()
        };
        let found = policy.evaluate(&evaluate_with_personal_info(password, &details));
        assert_eq!(found.status, PolicyStatus::Failed);
        assert_eq!(found.findings, [PolicyFinding::PersonalInformation]);

        details.username = Box::new(String::from("lirio")).into();
        assert_eq!(
            policy
                .evaluate(&evaluate_with_personal_info(password, &details))
                .status,
            PolicyStatus::Passed
        );
    }

    #[test]
    fn known_failure_takes_precedence_over_an_incomplete_check() {
        let result = policy("allow_common_passwords = false\nallow_personal_information = false")
            .evaluate(&evaluate("Password123!"));
        assert_eq!(result.status, PolicyStatus::Failed);
        assert_eq!(
            result.findings,
            [
                PolicyFinding::CommonPassword,
                PolicyFinding::PersonalInformationUnchecked
            ]
        );
    }

    #[test]
    fn rejects_invalid_toml_schema_and_minima() {
        for value in [
            "min_length = -1",
            "min_length = 65536",
            "min_length = \"15\"",
            "min_len = 15",
            "min_length = [",
        ] {
            assert!(format!("[password_policy]\n{value}")
                .parse::<PasswordPolicy>()
                .is_err());
        }
        assert!("min_length = 15".parse::<PasswordPolicy>().is_err());
    }
}
