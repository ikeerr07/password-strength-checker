use crate::patterns_helper::{
    detect_alphabetic_sequences, detect_common_words, detect_dates, detect_keyboard_patterns,
    detect_leetspeak, detect_numeric_sequences, detect_repeated_chars, detect_repeated_patterns,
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

pub struct PatternResult {
    pub patterns_detected: Vec<PatternType>,
    pub count: usize,
}

pub fn patterns(password: &str) -> PatternResult {
    let mut detected_patterns: Vec<PatternType> = Vec::new();

    if detect_numeric_sequences(password) {
        detected_patterns.push(PatternType::Numeric);
    }
    if detect_alphabetic_sequences(password) {
        detected_patterns.push(PatternType::Alphabetic);
    }
    if detect_repeated_chars(password) {
        detected_patterns.push(PatternType::RepeatedChar);
    }
    if detect_keyboard_patterns(password) {
        detected_patterns.push(PatternType::KeyboardPatterns);
    }
    if detect_common_words(password) {
        detected_patterns.push(PatternType::Common);
    }
    if detect_dates(password) {
        detected_patterns.push(PatternType::Dates);
    }
    if detect_repeated_patterns(password) {
        detected_patterns.push(PatternType::RepeatedPatt);
    }
    if detect_leetspeak(password) {
        detected_patterns.push(PatternType::Leetspeak);
    }

    let count = detected_patterns.len();
    PatternResult {
        patterns_detected: detected_patterns,
        count,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn collects_multiple_types() {
        let result = patterns("Password1234!");
        assert!(result.patterns_detected.contains(&PatternType::Numeric));
        assert!(result.patterns_detected.contains(&PatternType::Common));
        assert_eq!(result.count, result.patterns_detected.len());
    }
    #[test]
    fn no_matches() {
        assert_eq!(patterns("zK9*Xf2").count, 0);
        assert_eq!(patterns("").count, 0);
    }
}
