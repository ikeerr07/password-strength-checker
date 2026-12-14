use crate::complexity::ComplexityResult;
use crate::length::LengthResult;
use crate::patterns::{PatternResult, PatternType};

#[derive(Debug, PartialEq, Eq)]
pub enum SecurityStatus {
    VeryWeak,
    Weak,
    Moderate,
    Strong,
    VeryStrong,
}

pub struct SecurityResult {
    pub score: usize,
    pub status: SecurityStatus,
    pub recommendations: Vec<&'static str>,
}

// A local heuristic, not an entropy estimate or a guarantee of security.
pub fn scoring(
    length: &LengthResult,
    complexity: &ComplexityResult,
    patterns: &PatternResult,
) -> SecurityResult {
    // Length contributes up to 80 points; character variety contributes up to 20.
    let base = length.count.saturating_mul(4).min(80) + complexity.score.min(4) * 5;
    let mut penalty = 0usize;
    let mut recommendations = Vec::new();
    if length.count < 15 {
        recommendations.push(
            "Use a longer password or passphrase (at least 15 characters for single-factor use).",
        );
    }
    for pattern in &patterns.patterns_detected {
        penalty += pattern.penalty;
        recommendations.push(pattern.recommendation);
    }
    let mut score = base.saturating_sub(penalty);
    if length.count < 8 {
        score = score.min(19);
    } else if length.count < 15 {
        score = score.min(59);
    }
    if patterns
        .patterns_detected
        .iter()
        .any(|p| matches!(p.kind, PatternType::Common | PatternType::Leetspeak))
    {
        score = score.min(39);
    } else if !patterns.patterns_detected.is_empty() {
        score = score.min(79);
    }
    let status = match score {
        0..=19 => SecurityStatus::VeryWeak,
        20..=39 => SecurityStatus::Weak,
        40..=59 => SecurityStatus::Moderate,
        60..=79 => SecurityStatus::Strong,
        _ => SecurityStatus::VeryStrong,
    };
    recommendations.push(
        "Use a unique password for every account; a password manager can generate random ones.",
    );
    recommendations
        .push("Enable MFA where available. This tool does not check breached passwords.");
    SecurityResult {
        score,
        status,
        recommendations,
    }
}
