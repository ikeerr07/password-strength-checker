use crate::guesses::{cheapest_split, Match};
use crate::patterns_helper::{
    detect_alphabetic_sequences, detect_common_words, detect_dates, detect_dictionary_words,
    detect_keyboard_patterns, detect_leetspeak, detect_names, detect_numeric_sequences,
    detect_repeated_chars, detect_repeated_patterns, Detector, PatternInput,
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
    DictionaryWords,
    Names,
}

/// Metadata for a detector, without the matched password text.
pub struct PatternRule {
    pub kind: PatternType,
    pub label: &'static str,
    pub recommendation: &'static str,
    detect: Detector,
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
            label: "Common passwords",
            recommendation: "Avoid common or leaked passwords.",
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
        PatternRule {
            kind: Self::DictionaryWords,
            label: "Dictionary words",
            recommendation: "Avoid single words; combine several random, unrelated words.",
            detect: detect_dictionary_words,
        },
        PatternRule {
            kind: Self::Names,
            label: "Names or surnames",
            recommendation: "Avoid names and surnames, especially your own or relatives'.",
            detect: detect_names,
        },
    ];
}

/// Categories used by the cheapest way to guess the password, and the number
/// of unique positions they cover.
pub struct PatternResult {
    pub patterns_detected: Vec<&'static PatternRule>,
    pub covered_chars: usize,
    /// The password from start to end, split as the cheapest guess explains
    /// it. Segments hold lengths and categories only, never characters.
    pub segments: Vec<PatternSegment>,
}

/// A run of consecutive characters guessed the same way.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct PatternSegment {
    /// Number of Unicode scalar values.
    pub len: usize,
    /// Pattern that explains the run, or `None` for characters guessed one by one.
    pub kind: Option<PatternType>,
}

#[cfg(test)]
pub fn patterns(password: &str) -> PatternResult {
    let length = password.chars().count();
    analyze(
        password,
        crate::entropy::bits_per_character(password, length),
    )
    .0
}

/// Detects patterns and prices the cheapest way to guess the password, when
/// an unmatched character costs `bits_per_char`. Only the patterns used by
/// that split are reported, so every reported pattern lowers the estimate.
pub(crate) fn analyze(password: &str, bits_per_char: f64) -> (PatternResult, f64) {
    let input = PatternInput::new(password);
    let mut matches: Vec<Match> = Vec::new();
    let mut rules: Vec<&'static PatternRule> = Vec::new();
    for rule in PatternType::RULES {
        (rule.detect)(&input, &mut |found| {
            matches.push(found);
            rules.push(rule);
        });
    }
    let estimate = cheapest_split(&matches, input.chars.len(), bits_per_char);
    // `used` lists a repeated block before the matches inside its first copy,
    // so painting in order keeps the most specific match for each position.
    let mut owner: Vec<Option<usize>> = vec![None; input.chars.len()];
    for &index in &estimate.used {
        owner[matches[index].range.clone()].fill(Some(index));
    }
    let mut segments: Vec<PatternSegment> = Vec::new();
    for (position, current) in owner.iter().enumerate() {
        if position > 0 && owner[position - 1] == *current {
            if let Some(last) = segments.last_mut() {
                last.len += 1;
            }
        } else {
            segments.push(PatternSegment {
                len: 1,
                kind: current.map(|index| rules[index].kind),
            });
        }
    }
    let patterns_detected = PatternType::RULES
        .iter()
        .filter(|rule| {
            estimate
                .used
                .iter()
                .any(|&index| rules[index].kind == rule.kind)
        })
        .collect();
    let result = PatternResult {
        patterns_detected,
        covered_chars: owner.iter().filter(|value| value.is_some()).count(),
        segments,
    };
    (result, estimate.bits)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_only_the_patterns_of_the_cheapest_split() {
        // "1234" is also a keyboard path and a leaked password, but the
        // numeric sequence from an obvious start is the cheapest explanation.
        let result = patterns("Password1234!");
        let kinds: Vec<_> = result
            .patterns_detected
            .iter()
            .map(|rule| rule.kind)
            .collect();
        assert_eq!(kinds, [PatternType::Numeric, PatternType::Common]);
        assert_eq!(result.covered_chars, 12);
    }

    #[cfg(feature = "dictionaries")]
    #[test]
    fn separates_leaked_passwords_from_words_and_names() {
        let kinds = |password| {
            patterns(password)
                .patterns_detected
                .iter()
                .map(|rule| rule.kind)
                .collect::<Vec<_>>()
        };
        assert_eq!(kinds("trustno1"), [PatternType::Common]);
        assert_eq!(kinds("Fictional#99"), [PatternType::DictionaryWords]);
        assert_eq!(kinds("Fernandez*Qz8"), [PatternType::Names]);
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

    fn segments(password: &str) -> Vec<(usize, Option<PatternType>)> {
        patterns(password)
            .segments
            .iter()
            .map(|segment| (segment.len, segment.kind))
            .collect()
    }

    #[test]
    fn segments_follow_the_cheapest_split_in_order() {
        assert_eq!(
            segments("Password1234!"),
            [
                (8, Some(PatternType::Common)),
                (4, Some(PatternType::Numeric)),
                (1, None),
            ]
        );
        assert_eq!(segments("zK9*Xf2"), [(7, None)]);
        assert!(segments("").is_empty());
    }

    #[test]
    fn segments_keep_adjacent_matches_of_the_same_kind_apart() {
        assert_eq!(
            segments("abcde!wxyz"),
            [
                (5, Some(PatternType::Alphabetic)),
                (1, None),
                (4, Some(PatternType::Alphabetic)),
            ]
        );
        let lengths: usize = segments("Password!P@ssw0rd")
            .iter()
            .map(|(len, _)| len)
            .sum();
        assert_eq!(lengths, 17);
    }

    #[test]
    fn segments_count_unicode_scalars_and_match_the_coverage() {
        for password in ["Contraseña2024!", "29/02/2024", "abcabcabc", "密碼密碼密碼"] {
            let result = patterns(password);
            let total: usize = result.segments.iter().map(|segment| segment.len).sum();
            assert_eq!(total, password.chars().count(), "{password}");
            let covered: usize = result
                .segments
                .iter()
                .filter(|segment| segment.kind.is_some())
                .map(|segment| segment.len)
                .sum();
            assert_eq!(covered, result.covered_chars, "{password}");
        }
    }
}
