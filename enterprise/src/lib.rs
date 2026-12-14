//! Enterprise features of Password Strength Checker: security policies,
//! CI/CD audits and report exports.
//!
//! This crate is distributed under a commercial licence. See `LICENSE`.

mod export;
mod policies;
mod reporting;

#[cfg(feature = "desktop")]
pub mod desktop;

#[cfg(test)]
use password_strength_checker::{evaluate, evaluate_with_personal_info, PersonalInfo};
use password_strength_checker::{BreachStatus, PasswordAnalysis, PatternType, PersonalInfoResult};

pub use export::{AuditReport, ExportFormat};
pub use policies::{PasswordPolicy, PolicyFinding, PolicyResult, PolicyStatus};

/// Commercial licence of the enterprise edition.
pub const LICENSE: &str = include_str!("../LICENSE");
