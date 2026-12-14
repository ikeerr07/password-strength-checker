//! Local password analysis for Rust applications.
//!
//! The evaluator returns structured results without retaining the password.
//!
//! ```
//! use password_strength_checker::{evaluate, PatternType};
//!
//! let analysis = evaluate("Password123!");
//! assert!(analysis.security.score < 60);
//! assert!(analysis.patterns.patterns_detected.iter().any(|rule| rule.kind == PatternType::Common));
//! ```

mod breach_status;
#[cfg(feature = "breach-check")]
mod breaches;
mod complexity;
mod dictionaries;
mod entropy;
#[cfg(feature = "generate")]
mod generator;
mod guesses;
mod length;
pub mod notices;
mod password_check;
mod patterns;
mod patterns_helper;
mod personal_info;
mod scoring;

#[cfg(feature = "cli")]
pub mod cli;

#[cfg(all(feature = "wasm", target_arch = "wasm32"))]
mod wasm;

pub use breach_status::BreachStatus;
#[cfg(feature = "breach-check")]
pub use breaches::{check_breaches, BreachQuery};
pub use complexity::{CharFlags, CharacterCounts, ComplexityResult, ComplexityStatus};
pub use entropy::EntropyAnalysis;
#[cfg(feature = "generate")]
pub use generator::{generate, GenerateError, GenerateOptions, LENGTH_RANGE};
pub use length::{LengthResult, LengthStatus};
pub use password_check::{evaluate, evaluate_with_personal_info, PasswordAnalysis};
pub use patterns::{PatternResult, PatternRule, PatternSegment, PatternType};
pub use personal_info::{PersonalInfo, PersonalInfoKind, PersonalInfoResult};
pub use scoring::{SecurityResult, SecurityStatus};
