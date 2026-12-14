use std::fmt;

use crate::complexity::ComplexityResult;
use crate::entropy::EntropyAnalysis;
use crate::length::LengthResult;
use crate::patterns::PatternResult;

#[derive(Debug, PartialEq, Eq)]
/// Classification of the overall local strength score.
pub enum SecurityStatus {
    VeryWeak,
    Weak,
    Fair,
    Strong,
    VeryStrong,
}

impl SecurityStatus {
    fn from_score(score: usize) -> Self {
        match score {
            0..=19 => Self::VeryWeak,
            20..=39 => Self::Weak,
            40..=59 => Self::Fair,
            60..=79 => Self::Strong,
            _ => Self::VeryStrong,
        }
    }
}

impl fmt::Display for SecurityStatus {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::VeryWeak => "Very Weak",
            Self::Weak => "Weak",
            Self::Fair => "Fair",
            Self::Strong => "Strong",
            Self::VeryStrong => "Very Strong",
        })
    }
}

pub struct SecurityResult {
    /// Relative strength score from 0 to 100.
    pub score: usize,
    pub status: SecurityStatus,
    pub recommendations: Vec<&'static str>,
}

// A local heuristic, not an entropy estimate or a guarantee of security.
pub fn scoring(
    length: &LengthResult,
    complexity: &ComplexityResult,
    patterns: &PatternResult,
    entropy: &EntropyAnalysis,
) -> SecurityResult {
    let length_points = length.count.saturating_mul(3).min(60);
    let variety_points = complexity.score.min(4) * 4;
    // The base entropy is used here because coverage is applied below to all points.
    let entropy_points = ((entropy.estimated_bits / 4.0) as usize).min(24);
    let base = length_points + variety_points + entropy_points;
    let uncovered = length.count - patterns.covered_chars;
    let mut score = (base as u128 * uncovered as u128)
        .checked_div(length.count as u128)
        .unwrap_or(0) as usize;
    if length.count < 8 {
        score = score.min(19);
    } else if length.count < 15 {
        score = score.min(59);
    }

    let mut recommendations = Vec::new();
    if length.count < 15 {
        recommendations.push(
            "Use a longer password or passphrase (at least 15 characters for single-factor use).",
        );
    }
    for pattern in &patterns.patterns_detected {
        recommendations.push(pattern.recommendation);
    }
    recommendations.push(
        "Use a unique password for every account; a password manager can generate random ones.",
    );
    recommendations.push("Enable MFA where available.");
    SecurityResult {
        score,
        status: SecurityStatus::from_score(score),
        recommendations,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_all_score_boundaries() {
        for (score, expected, label) in [
            (0, SecurityStatus::VeryWeak, "Very Weak"),
            (19, SecurityStatus::VeryWeak, "Very Weak"),
            (20, SecurityStatus::Weak, "Weak"),
            (39, SecurityStatus::Weak, "Weak"),
            (40, SecurityStatus::Fair, "Fair"),
            (59, SecurityStatus::Fair, "Fair"),
            (60, SecurityStatus::Strong, "Strong"),
            (79, SecurityStatus::Strong, "Strong"),
            (80, SecurityStatus::VeryStrong, "Very Strong"),
            (100, SecurityStatus::VeryStrong, "Very Strong"),
        ] {
            let status = SecurityStatus::from_score(score);
            assert_eq!(status, expected);
            assert_eq!(status.to_string(), label);
        }
    }
}
