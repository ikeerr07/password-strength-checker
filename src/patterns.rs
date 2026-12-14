use crate::patterns_helper::{
    detect_alphabetic_sequences, detect_common_words, detect_dates, detect_keyboard_patterns,
    detect_leetspeak, detect_numeric_sequences, detect_repeated_chars, detect_repeated_patterns,
    PatternInput,
};

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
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

pub struct PatternRule {
    pub kind: PatternType,
    pub label: &'static str,
    pub penalty: usize,
    pub recommendation: &'static str,
    detect: fn(&PatternInput) -> bool,
}

impl PatternType {
    pub const RULES: &'static [PatternRule] = &[
        PatternRule {
            kind: Self::Numeric,
            label: "Numeric sequences",
            penalty: 15,
            recommendation: "Avoid consecutive digits.",
            detect: detect_numeric_sequences,
        },
        PatternRule {
            kind: Self::Alphabetic,
            label: "Alphabetic sequences",
            penalty: 15,
            recommendation: "Avoid consecutive letters.",
            detect: detect_alphabetic_sequences,
        },
        PatternRule {
            kind: Self::RepeatedChar,
            label: "Repeated characters",
            penalty: 15,
            recommendation: "Avoid long runs of identical characters.",
            detect: detect_repeated_chars,
        },
        PatternRule {
            kind: Self::KeyboardPatterns,
            label: "Keyboard patterns",
            penalty: 15,
            recommendation: "Avoid predictable keyboard paths.",
            detect: detect_keyboard_patterns,
        },
        PatternRule {
            kind: Self::Common,
            label: "Common words",
            penalty: 30,
            recommendation: "Avoid common passwords or predictable words.",
            detect: detect_common_words,
        },
        PatternRule {
            kind: Self::Dates,
            label: "Possible dates or years",
            penalty: 10,
            recommendation: "Avoid predictable years and personal dates.",
            detect: detect_dates,
        },
        PatternRule {
            kind: Self::RepeatedPatt,
            label: "Repeated patterns",
            penalty: 20,
            recommendation: "Avoid repeated blocks of characters.",
            detect: detect_repeated_patterns,
        },
        PatternRule {
            kind: Self::Leetspeak,
            label: "Leetspeak",
            penalty: 25,
            recommendation: "Avoid predictable substitutions in common words.",
            detect: detect_leetspeak,
        },
    ];
}

pub struct PatternResult {
    pub patterns_detected: Vec<&'static PatternRule>,
}

pub fn patterns(password: &str) -> PatternResult {
    let input = PatternInput::new(password);
    let patterns_detected = PatternType::RULES
        .iter()
        .filter(|rule| (rule.detect)(&input))
        .collect();
    PatternResult { patterns_detected }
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
}
