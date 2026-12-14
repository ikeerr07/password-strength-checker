use crate::complexity::{complexity, ComplexityResult};
use crate::entropy::{bits_per_character, estimate, EntropyAnalysis};
use crate::length::{length, LengthResult};
use crate::patterns::{analyze, PatternResult};
use crate::personal_info::{detect, PersonalInfo, PersonalInfoResult};
use crate::scoring::{scoring, SecurityResult};

/// Structured output from the local evaluator. Contains no password text.
pub struct PasswordAnalysis {
    pub length: LengthResult,
    pub complexity: ComplexityResult,
    pub patterns: PatternResult,
    pub entropy: EntropyAnalysis,
    pub security: SecurityResult,
    pub personal_info: PersonalInfoResult,
}

/// Borrow a password for analysis and return only the derived results.
/// The caller controls the lifetime and cleanup of the supplied buffer.
pub fn evaluate(password: &str) -> PasswordAnalysis {
    evaluate_with_result(password, PersonalInfoResult::Skipped)
}

pub fn evaluate_with_personal_info(password: &str, info: &PersonalInfo) -> PasswordAnalysis {
    evaluate_with_result(password, detect(password, info))
}

fn evaluate_with_result(password: &str, personal_info: PersonalInfoResult) -> PasswordAnalysis {
    let length = length(password);
    let complexity = complexity(password);
    let bits_per_character = bits_per_character(password, length.count);
    let (patterns, guess_bits) = analyze(password, bits_per_character);
    let entropy = estimate(length.count, bits_per_character, guess_bits);
    let security = scoring(&length, &patterns, &entropy);
    PasswordAnalysis {
        length,
        complexity,
        patterns,
        entropy,
        security,
        personal_info,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::patterns::PatternType;
    use crate::scoring::SecurityStatus;

    #[test]
    fn empty_password() {
        let analysis = evaluate("");
        assert_eq!(analysis.patterns.covered_chars, 0);
        assert_eq!(analysis.security.score, 0);
        assert_eq!(analysis.security.status, SecurityStatus::VeryWeak);
        assert_eq!(
            analysis.entropy,
            EntropyAnalysis {
                estimated_bits: 0.0,
                pattern_penalty_bits: 0.0,
                adjusted_bits: 0.0,
            }
        );
    }
    #[test]
    fn scores_at_length_boundaries() {
        for (password, score, status) in [
            ("zK9*Xf2", 19, SecurityStatus::VeryWeak),
            ("zK9*Xf2!", 52, SecurityStatus::Fair),
            ("zK9*Xf2!rU8^mQ", 59, SecurityStatus::Fair),
            ("zK9*Xf2!rU8^mQ5", 98, SecurityStatus::VeryStrong),
        ] {
            let result = evaluate(password).security;
            assert_eq!(result.score, score);
            assert_eq!(result.status, status);
        }
    }

    #[test]
    fn without_patterns_the_score_is_one_point_per_bit() {
        let analysis = evaluate("zK9*Xf2!");
        assert_eq!(analysis.entropy.adjusted_bits, 52.4);
        assert_eq!(analysis.security.score, 52);
    }

    #[test]
    fn overlapping_patterns_are_priced_by_the_cheapest_split() {
        let analysis = evaluate("Password1234567890!");
        assert_eq!(analysis.patterns.covered_chars, 18);
        assert_eq!(analysis.security.score, 24);
        assert_eq!(analysis.security.status, SecurityStatus::Weak);
        assert_eq!(
            analysis.entropy,
            EntropyAnalysis {
                estimated_bits: 124.5,
                pattern_penalty_bits: 100.4,
                adjusted_bits: 24.1,
            }
        );
        assert_eq!(
            &analysis.security.recommendations[..3],
            [
                "Avoid consecutive digits.",
                "Avoid predictable keyboard paths.",
                "Avoid common passwords or predictable words.",
            ]
        );
    }

    #[test]
    fn a_longer_sequence_lowers_the_adjusted_entropy() {
        let shorter_sequence = evaluate("aBcD!zK9*Xf2!rU8^mQ5");
        let longer_sequence = evaluate("aBcDeFgH*Xf2!rU8^mQ5");
        assert_eq!(shorter_sequence.length.count, longer_sequence.length.count);
        for analysis in [&shorter_sequence, &longer_sequence] {
            let [rule] = analysis.patterns.patterns_detected.as_slice() else {
                panic!("expected just one rule to match");
            };
            assert_eq!(rule.kind, PatternType::Alphabetic);
            assert_eq!(analysis.entropy.estimated_bits, 131.1);
        }
        assert_eq!(shorter_sequence.patterns.covered_chars, 4);
        assert_eq!(longer_sequence.patterns.covered_chars, 8);
        assert_eq!(shorter_sequence.entropy.adjusted_bits, 112.2);
        assert_eq!(longer_sequence.entropy.adjusted_bits, 91.0);
        assert_eq!(shorter_sequence.security.score, 100);
        assert_eq!(longer_sequence.security.score, 91);
    }

    #[test]
    fn common_word_with_a_short_suffix_remains_weak() {
        let analysis = evaluate("Password123!");
        assert_eq!(analysis.patterns.covered_chars, 8);
        assert_eq!(analysis.security.score, 31);
        assert_eq!(analysis.security.status, SecurityStatus::Weak);
    }

    #[test]
    fn a_common_password_costs_its_rank_however_long_it_is() {
        for password in ["password", "PASSWORD", "passwordpassword"] {
            let analysis = evaluate(password);
            assert!(analysis.entropy.adjusted_bits <= 1.0, "{password}");
            assert_eq!(analysis.security.status, SecurityStatus::VeryWeak);
        }
    }

    #[test]
    fn long_passphrase_with_one_character_category_can_score_high() {
        let analysis = evaluate("luna cobre tilo musgo");
        assert_eq!(analysis.complexity.score, 1);
        assert_eq!(analysis.patterns.covered_chars, 0);
        assert_eq!(analysis.security.score, 99);
        assert_eq!(analysis.security.status, SecurityStatus::VeryStrong);
    }

    #[test]
    fn coverage_counts_unicode_scalars() {
        let analysis = evaluate("İ🪁🪁🪁🪁-CONTRASEÑA");
        assert_eq!(analysis.length.count, 16);
        assert_eq!(analysis.patterns.covered_chars, 14);
        assert_eq!(analysis.security.score, 25);
        assert_eq!(analysis.security.status, SecurityStatus::Weak);
    }

    #[test]
    fn entropy_uses_the_alphabet_of_a_single_ascii_category() {
        let analysis = evaluate("mrvx");
        assert_eq!(
            analysis.entropy,
            EntropyAnalysis {
                estimated_bits: 18.8,
                pattern_penalty_bits: 0.0,
                adjusted_bits: 18.8,
            }
        );
    }

    #[test]
    fn entropy_includes_space_and_distinct_non_ascii_scalars() {
        let analysis = evaluate("a éé🪁");
        assert_eq!(analysis.length.count, 5);
        assert_eq!(
            analysis.entropy,
            EntropyAnalysis {
                estimated_bits: 24.3,
                pattern_penalty_bits: 0.0,
                adjusted_bits: 24.3,
            }
        );
    }

    #[test]
    fn a_pattern_spanning_the_password_costs_only_its_guesses() {
        // "1234" starts at an obvious point: 4 starts × 4 characters = 16 guesses.
        let analysis = evaluate("1234");
        assert_eq!(analysis.patterns.covered_chars, analysis.length.count);
        assert_eq!(
            analysis.entropy,
            EntropyAnalysis {
                estimated_bits: 13.3,
                pattern_penalty_bits: 9.3,
                adjusted_bits: 4.0,
            }
        );
    }

    #[test]
    fn long_password_without_patterns_can_score_100() {
        assert_eq!(evaluate("zK9*Xf2!rU8^mQ5$vL7#").security.score, 100);
    }
}
