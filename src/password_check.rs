use crate::complexity::{complexity, ComplexityResult};
use crate::length::{length, LengthResult};
use crate::patterns::{patterns, PatternResult};
use crate::scoring::{scoring, SecurityResult};

pub struct PasswordAnalysis {
    pub length: LengthResult,
    pub complexity: ComplexityResult,
    pub patterns: PatternResult,
    pub security: SecurityResult,
}

pub fn evaluate(password: &str) -> PasswordAnalysis {
    let length = length(password);
    let complexity = complexity(password);
    let patterns = patterns(password);
    let security = scoring(&length, &complexity, &patterns);
    PasswordAnalysis {
        length,
        complexity,
        patterns,
        security,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scoring::SecurityStatus;

    #[test]
    fn empty_password() {
        assert_eq!(evaluate("").security.score, 0);
    }
    #[test]
    fn scores_at_length_boundaries() {
        for (password, score, status) in [
            ("zK9*Xf2", 19, SecurityStatus::VeryWeak),
            ("zK9*Xf2!", 52, SecurityStatus::Moderate),
            ("zK9*Xf2!rU8^mQ", 59, SecurityStatus::Moderate),
            ("zK9*Xf2!rU8^mQ5", 80, SecurityStatus::VeryStrong),
        ] {
            let result = evaluate(password).security;
            assert_eq!(result.score, score);
            assert_eq!(result.status, status);
        }
    }
    #[test]
    fn overlapping_patterns_are_penalized() {
        let result = evaluate("Password1234567890!").security;
        assert_eq!(result.score, 36);
        assert_eq!(result.status, SecurityStatus::Weak);
        assert_eq!(
            &result.recommendations[..3],
            [
                "Avoid consecutive digits.",
                "Avoid predictable keyboard paths.",
                "Avoid common passwords or predictable words.",
            ]
        );
    }
    #[test]
    fn patterns_cap_the_score() {
        assert_eq!(evaluate("zK9*Xf2!rU8^mQ5$vL7#Password").security.score, 39);
        assert_eq!(evaluate("zK9*Xf2!rU8^mQ5$vL7#P@ssw0rd").security.score, 39);
        assert_eq!(
            evaluate("zK9*Xf2!rU8^mQ5$vL7#2400/02/29").security.score,
            79
        );
    }
    #[test]
    fn long_password_without_patterns_can_score_100() {
        assert_eq!(evaluate("zK9*Xf2!rU8^mQ5$vL7#").security.score, 100);
    }
}
