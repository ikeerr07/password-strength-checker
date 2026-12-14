use std::ops::Range;

use crate::patterns_helper::{
    detect_alphabetic_sequences, detect_common_words, detect_dates, detect_keyboard_patterns,
    detect_leetspeak, detect_numeric_sequences, detect_repeated_chars, detect_repeated_patterns,
    PatternInput,
};

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
/// Category of a recognizable pattern.
pub enum PatternType {
    Numeric,
    Alphabetic,
    RepeatedChar,
    KeyboardPatterns,
    Common,
    Dates,
    RepeatedPatt,
    Leetspeak,
}

/// Metadata for a detector, without the matched password text.
pub struct PatternRule {
    pub kind: PatternType,
    pub label: &'static str,
    pub recommendation: &'static str,
    detect: fn(&PatternInput, &mut dyn FnMut(Range<usize>)),
}

impl PatternType {
    pub const RULES: &'static [PatternRule] = &[
        PatternRule {
            kind: Self::Numeric,
            label: "Numeric sequences",
            recommendation: "Avoid consecutive digits.",
            detect: detect_numeric_sequences,
        },
        PatternRule {
            kind: Self::Alphabetic,
            label: "Alphabetic sequences",
            recommendation: "Avoid consecutive letters.",
            detect: detect_alphabetic_sequences,
        },
        PatternRule {
            kind: Self::RepeatedChar,
            label: "Repeated characters",
            recommendation: "Avoid long runs of identical characters.",
            detect: detect_repeated_chars,
        },
        PatternRule {
            kind: Self::KeyboardPatterns,
            label: "Keyboard patterns",
            recommendation: "Avoid predictable keyboard paths.",
            detect: detect_keyboard_patterns,
        },
        PatternRule {
            kind: Self::Common,
            label: "Common words",
            recommendation: "Avoid common passwords or predictable words.",
            detect: detect_common_words,
        },
        PatternRule {
            kind: Self::Dates,
            label: "Possible dates or years",
            recommendation: "Avoid predictable years and personal dates.",
            detect: detect_dates,
        },
        PatternRule {
            kind: Self::RepeatedPatt,
            label: "Repeated patterns",
            recommendation: "Avoid repeated blocks of characters.",
            detect: detect_repeated_patterns,
        },
        PatternRule {
            kind: Self::Leetspeak,
            label: "Leetspeak",
            recommendation: "Avoid predictable substitutions in common words.",
            detect: detect_leetspeak,
        },
    ];
}

/// Matched categories and the number of unique positions they cover.
pub struct PatternResult {
    pub patterns_detected: Vec<&'static PatternRule>,
    pub covered_chars: usize,
}

pub fn patterns(password: &str) -> PatternResult {
    let input = PatternInput::new(password);
    let mut covered = vec![false; input.chars.len()];
    let mut patterns_detected = Vec::new();
    for rule in PatternType::RULES {
        let mut found = false;
        (rule.detect)(&input, &mut |span| {
            covered[span].fill(true);
            found = true;
        });
        if found {
            patterns_detected.push(rule);
        }
    }
    PatternResult {
        patterns_detected,
        covered_chars: covered.into_iter().filter(|&value| value).count(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collects_multiple_types() {
        let result = patterns("Password1234!");
        let kinds: Vec<_> = result
            .patterns_detected
            .iter()
            .map(|rule| rule.kind)
            .collect();
        assert_eq!(
            kinds,
            [
                PatternType::Numeric,
                PatternType::KeyboardPatterns,
                PatternType::Common,
            ]
        );
    }

    #[test]
    fn no_matches() {
        assert!(patterns("zK9*Xf2").patterns_detected.is_empty());
        assert!(patterns("").patterns_detected.is_empty());
    }

    #[test]
    fn counts_disjoint_occurrences_of_the_same_category() {
        let result = patterns("abcde!wxyz");
        let [rule] = result.patterns_detected.as_slice() else {
            panic!("expected just one rule to match");
        };
        assert_eq!(rule.kind, PatternType::Alphabetic);
        assert_eq!(result.covered_chars, 9);
    }

    #[test]
    fn finds_leetspeak_next_to_an_unmodified_word() {
        let result = patterns("Password!P@ssw0rd");
        assert_eq!(result.patterns_detected.len(), 2);
        assert_eq!(result.patterns_detected[0].kind, PatternType::Common);
        assert_eq!(result.patterns_detected[1].kind, PatternType::Leetspeak);
        assert_eq!(result.covered_chars, 16);
    }

    #[test]
    fn a_date_and_its_year_cover_the_same_characters_only_once() {
        assert_eq!(patterns("29/02/2024").covered_chars, 10);
    }
}
