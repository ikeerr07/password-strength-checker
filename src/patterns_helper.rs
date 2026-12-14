use std::ops::Range;

use zeroize::Zeroizing;

use crate::dictionaries::{Dictionary, COMMON_PASSWORDS, MIN_WORD_LEN, NAMES, WORDS};
use crate::guesses::{substitution_variations, uppercase_variations, year_guesses, Cost, Match};

/// Signature shared by every detector: it reports each match with its cost.
pub type Detector = fn(&PatternInput, &mut dyn FnMut(Match));

const MIN_PATTERN_LEN: usize = 4;

pub struct PatternInput {
    pub(crate) chars: Zeroizing<Vec<char>>,
    lowercase: Zeroizing<String>,
    /// `lowercase` after leetspeak substitutions. They replace one ASCII byte
    /// with another, so both strings share `lowercase_offsets`.
    leetspeak: Zeroizing<String>,
    lowercase_offsets: Zeroizing<Vec<usize>>,
}

impl PatternInput {
    pub fn new(password: &str) -> Self {
        let mut chars = Zeroizing::new(Vec::with_capacity(password.chars().count()));
        chars.extend(password.chars());
        let lowercase_bytes = chars
            .iter()
            .flat_map(|character| character.to_lowercase())
            .map(char::len_utf8)
            .sum();
        let mut lowercase = Zeroizing::new(String::with_capacity(lowercase_bytes));
        let mut lowercase_offsets = Zeroizing::new(Vec::with_capacity(chars.len() + 1));
        for &character in chars.iter() {
            lowercase_offsets.push(lowercase.len());
            lowercase.extend(character.to_lowercase());
        }
        lowercase_offsets.push(lowercase.len());
        let mut leetspeak = Zeroizing::new(String::with_capacity(lowercase.len()));
        leetspeak.extend(lowercase.chars().map(leet_character));
        Self {
            chars,
            lowercase,
            leetspeak,
            lowercase_offsets,
        }
    }

    /// Reports every span of original scalars whose lowercase form is a word
    /// of the dictionaries, with its best rank. With `leetspeak`, only spans
    /// that need a substitution to match are reported. Spans are borrowed
    /// from the protected buffers, so no copy of the password is made.
    fn record_dictionary_matches(
        &self,
        dictionaries: &[&Dictionary],
        leetspeak: bool,
        record: &mut dyn FnMut(Range<usize>, usize),
    ) {
        let text = if leetspeak {
            &self.leetspeak
        } else {
            &self.lowercase
        };
        let offsets = &self.lowercase_offsets;
        let len = self.chars.len();
        for dictionary in dictionaries {
            let longest = dictionary.longest();
            for start in 0..len {
                let last = len.min(start + longest);
                for end in start + MIN_WORD_LEN..=last {
                    let bytes = offsets[start]..offsets[end];
                    if leetspeak && self.lowercase[bytes.clone()] == text[bytes.clone()] {
                        continue;
                    }
                    if let Some(rank) = dictionary.rank(&text[bytes]) {
                        record(start..end, rank);
                    }
                }
            }
        }
    }
}

/// Lowercase form of a scalar when it maps to a single scalar.
fn simple_lowercase(c: char) -> char {
    let mut lower = c.to_lowercase();
    match (lower.next(), lower.next()) {
        (Some(single), None) => single,
        _ => c,
    }
}

fn record_windows(
    chars: &[char],
    size: usize,
    guesses: impl Fn(&[char]) -> Option<f64>,
    record: &mut dyn FnMut(Match),
) {
    for (start, window) in chars.windows(size).enumerate() {
        if let Some(guesses) = guesses(window) {
            record(Match::bits(start..start + size, guesses));
        }
    }
}

/// Reports every span of at least four scalars inside the runs that
/// `run_len(start)` finds, so the cheapest split can use any part of a run.
fn record_runs(
    len: usize,
    run_len: impl Fn(usize) -> usize,
    guesses: impl Fn(Range<usize>) -> f64,
    record: &mut dyn FnMut(Match),
) {
    for start in 0..len {
        let run = run_len(start);
        for end in start + MIN_PATTERN_LEN..=start + run {
            record(Match::bits(start..end, guesses(start..end)));
        }
    }
}

// Four or more adjacent ASCII digits in ascending or descending order.
pub fn detect_numeric_sequences(input: &PatternInput, record: &mut dyn FnMut(Match)) {
    detect_sequences(input, char::is_ascii_digit, 10.0, record);
}

// Four or more adjacent ASCII letters in alphabetical order, ignoring case.
pub fn detect_alphabetic_sequences(input: &PatternInput, record: &mut dyn FnMut(Match)) {
    detect_sequences(input, char::is_ascii_alphabetic, 26.0, record);
}

// Shared by the numeric and alphabetic detectors. Sequences that start at an
// obvious point (a, z, 0, 1, 9) are tried first; the rest cost one guess per
// possible start, doubled for descending order and multiplied by the length.
fn detect_sequences(
    input: &PatternInput,
    in_class: fn(&char) -> bool,
    alphabet: f64,
    record: &mut dyn FnMut(Match),
) {
    let chars = &input.chars;
    let code = |i: usize| chars[i].to_ascii_lowercase() as i32;
    for step in [1, -1] {
        record_runs(
            chars.len(),
            |start| {
                if !in_class(&chars[start]) {
                    return 0;
                }
                1 + (start + 1..chars.len())
                    .take_while(|&i| in_class(&chars[i]) && code(i) - code(i - 1) == step)
                    .count()
            },
            |span| {
                let first = chars[span.start].to_ascii_lowercase();
                let starts = if matches!(first, 'a' | 'z' | '0' | '1' | '9') {
                    4.0
                } else {
                    alphabet
                };
                let direction = if step < 0 { 2.0 } else { 1.0 };
                starts * direction * span.len() as f64 * uppercase_variations(&chars[span])
            },
            record,
        );
    }
}

// Four or more identical consecutive Unicode scalar values.
pub fn detect_repeated_chars(input: &PatternInput, record: &mut dyn FnMut(Match)) {
    let chars = &input.chars;
    let mut start = 0;
    while start < chars.len() {
        let run = chars[start..]
            .iter()
            .take_while(|&&c| c == chars[start])
            .count();
        if run >= MIN_PATTERN_LEN {
            record(Match {
                range: start..start + run,
                cost: Cost::Repeat {
                    block_len: 1,
                    count: run,
                },
            });
        }
        start += run;
    }
}

// Horizontal keyboard rows and selected vertical/diagonal paths.
pub fn detect_keyboard_patterns(input: &PatternInput, record: &mut dyn FnMut(Match)) {
    const PATHS: &[&str] = &[
        "1234567890",
        "qwertyuiop",
        "asdfghjklñ",
        "zxcvbnm",
        "1qaz",
        "2wsx",
        "3edc",
        "4rfv",
        "5tgb",
        "6yhn",
        "7ujm",
        "1qws",
        "2wed",
        "3erf",
        "4rtg",
        "5tyh",
        "6yuj",
        "7uik",
        "qazx",
        "wsxc",
        "edcv",
        "rfvb",
        "tgbn",
        "1470",
        "2580",
    ];
    // Starting keys and average neighbours on a US QWERTY layout, as in zxcvbn.
    const STARTING_KEYS: f64 = 94.0;
    const AVERAGE_NEIGHBOURS: f64 = 4.6;

    let chars = &input.chars;
    for path in PATHS {
        let forward: Vec<char> = path.chars().collect();
        let backward: Vec<char> = forward.iter().rev().copied().collect();
        for keys in [forward, backward] {
            record_runs(
                chars.len(),
                |start| {
                    let lower = simple_lowercase(chars[start]);
                    let Some(first) = keys.iter().position(|&key| key == lower) else {
                        return 0;
                    };
                    chars[start..]
                        .iter()
                        .zip(&keys[first..])
                        .take_while(|&(&c, &key)| simple_lowercase(c) == key)
                        .count()
                },
                |span| {
                    (span.len() - 1) as f64
                        * STARTING_KEYS
                        * AVERAGE_NEIGHBOURS
                        * uppercase_variations(&chars[span])
                },
                record,
            );
        }
    }
}

// Leaked and default passwords, without substitutions.
pub fn detect_common_words(input: &PatternInput, record: &mut dyn FnMut(Match)) {
    record_words(input, COMMON_PASSWORDS, false, record);
}

// Leaked and default passwords obscured by predictable substitutions.
pub fn detect_leetspeak(input: &PatternInput, record: &mut dyn FnMut(Match)) {
    record_words(input, COMMON_PASSWORDS, true, record);
}

// Frequent English words, with or without substitutions.
pub fn detect_dictionary_words(input: &PatternInput, record: &mut dyn FnMut(Match)) {
    record_words(input, WORDS, false, record);
    record_words(input, WORDS, true, record);
}

// First names and surnames, with or without substitutions.
pub fn detect_names(input: &PatternInput, record: &mut dyn FnMut(Match)) {
    record_words(input, NAMES, false, record);
    record_words(input, NAMES, true, record);
}

// A dictionary word costs its rank times its capitalization variants and, for
// leetspeak, the variants of its substitutions.
fn record_words(
    input: &PatternInput,
    dictionaries: &[&Dictionary],
    leetspeak: bool,
    record: &mut dyn FnMut(Match),
) {
    input.record_dictionary_matches(dictionaries, leetspeak, &mut |span, rank| {
        let word = &input.chars[span.clone()];
        let mut guesses = rank as f64 * uppercase_variations(word);
        if leetspeak {
            let mut pairs = Zeroizing::new(Vec::with_capacity(word.len()));
            pairs.extend(word.iter().map(|&c| {
                let lower = simple_lowercase(c);
                (lower, leet_character(lower))
            }));
            guesses *= substitution_variations(&pairs);
        }
        record(Match::bits(span, guesses));
    });
}

// Potential years (1900–2099) and valid calendar dates in numeric formats.
// A year costs its distance from the reference year; a date adds the day of
// the year, and a separator adds the choice among the supported ones.
pub fn detect_dates(input: &PatternInput, record: &mut dyn FnMut(Match)) {
    const DAYS: f64 = 365.0;
    const SEPARATORS: f64 = 4.0;
    let chars = &input.chars;
    let date = |year: &[char], month: &[char], day: &[char]| {
        let year = parse_digits(year);
        valid_date(year, parse_digits(month), parse_digits(day))
            .then(|| year_guesses(year.expect("valid date has a year")) * DAYS)
    };
    let cheaper = |a: Option<f64>, b: Option<f64>| match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
    record_windows(
        chars,
        4,
        |w| {
            parse_digits(w)
                .filter(|year| (1900..=2099).contains(year))
                .map(year_guesses)
        },
        record,
    );
    record_windows(
        chars,
        8,
        |w| {
            cheaper(
                date(&w[0..4], &w[4..6], &w[6..8]),
                date(&w[4..8], &w[2..4], &w[0..2]),
            )
        },
        record,
    );
    record_windows(
        chars,
        10,
        |w| {
            let year_first = (is_separator(w[4]) && w[4] == w[7])
                .then(|| date(&w[0..4], &w[5..7], &w[8..10]))
                .flatten();
            let day_first = (is_separator(w[2]) && w[2] == w[5])
                .then(|| date(&w[6..10], &w[3..5], &w[0..2]))
                .flatten();
            cheaper(year_first, day_first).map(|guesses| guesses * SEPARATORS)
        },
        record,
    );
}

fn parse_digits(chars: &[char]) -> Option<u32> {
    // Date fields have two or four digits, so the accumulation fits in u32.
    chars
        .iter()
        .try_fold(0, |value, c| Some(value * 10 + c.to_digit(10)?))
}

fn is_separator(c: char) -> bool {
    matches!(c, '-' | '/' | '.')
}

pub(crate) fn valid_date(year: Option<u32>, month: Option<u32>, day: Option<u32>) -> bool {
    let (Some(year), Some(month), Some(day)) = (year, month, day) else {
        return false;
    };
    if !(1..=9999).contains(&year) {
        return false;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    (1..=max_day).contains(&day)
}

// Two or more adjacent copies of a block of 2–8 characters, excluding
// single-char runs. The block is priced by the model itself. Each run of
// copies is reported once, from its first copy, so long inputs stay linear.
pub fn detect_repeated_patterns(input: &PatternInput, record: &mut dyn FnMut(Match)) {
    let chars = &input.chars;
    for size in 2..=8 {
        let Some(last_pair) = chars.len().checked_sub(size * 2) else {
            continue;
        };
        // copies[i]: adjacent copies of the block that starts at i.
        let mut copies = vec![1; last_pair + 1];
        for start in (0..=last_pair).rev() {
            if chars[start..start + size] == chars[start + size..start + size * 2] {
                copies[start] = copies.get(start + size).copied().unwrap_or(1) + 1;
            }
        }
        for start in 0..=last_pair {
            let count = copies[start];
            let block = &chars[start..start + size];
            let continues_previous = start >= size && copies[start - size] > 1;
            if count >= 2 && !continues_previous && block.iter().any(|c| *c != block[0]) {
                record(Match {
                    range: start..start + size * count,
                    cost: Cost::Repeat {
                        block_len: size,
                        count,
                    },
                });
            }
        }
    }
}

pub(crate) fn leet_character(c: char) -> char {
    match c {
        '0' => 'o',
        '1' | '!' | '|' => 'i',
        '2' => 'z',
        '3' => 'e',
        '4' | '@' => 'a',
        '5' | '$' => 's',
        '6' => 'g',
        '7' | '+' => 't',
        '8' => 'b',
        '9' => 'g',
        _ => c,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn matches(detector: Detector, password: &str) -> Vec<Match> {
        let mut found = Vec::new();
        detector(&PatternInput::new(password), &mut |m| found.push(m));
        found
    }

    fn detects(detector: Detector, password: &str) -> bool {
        !matches(detector, password).is_empty()
    }

    fn longest(detector: Detector, password: &str) -> Range<usize> {
        matches(detector, password)
            .into_iter()
            .map(|m| m.range)
            .max_by_key(|range| range.len())
            .expect("a match")
    }

    fn bits(found: &Match) -> f64 {
        match found.cost {
            Cost::Bits(bits) => bits,
            Cost::Repeat { .. } => panic!("expected a fixed cost"),
        }
    }

    #[test]
    fn numeric_sequences() {
        for password in ["Hola1234!", "9876", "3210", "0123", "1829abc1234"] {
            assert!(detects(detect_numeric_sequences, password));
        }
        for password in ["1829", "1111", "123", "12ab34", "", "９８７６", "7890"] {
            assert!(!detects(detect_numeric_sequences, password));
        }
        assert_eq!(longest(detect_numeric_sequences, "x123456y"), 1..7);
    }
    #[test]
    fn alphabetic_sequences() {
        for password in ["aBcD", "ZYXW", "!mnop5"] {
            assert!(detects(detect_alphabetic_sequences, password));
        }
        for password in ["abXd", "abc", "aaaa", "ab12cd", "ñopq"] {
            assert!(!detects(detect_alphabetic_sequences, password));
        }
    }
    #[test]
    fn sequences_from_an_obvious_start_are_cheaper() {
        let cost = |password| bits(&matches(detect_numeric_sequences, password)[0]);
        assert!(cost("1234") < cost("4567"));
        assert!(cost("4567") < cost("7654"));
    }
    #[test]
    fn repeated_chars() {
        assert!(detects(detect_repeated_chars, "xAAAA!"));
        assert!(detects(detect_repeated_chars, "😊😊😊😊"));
        assert!(!detects(detect_repeated_chars, "aaa"));
        assert!(!detects(detect_repeated_chars, "aAaA"));
        assert_eq!(
            matches(detect_repeated_chars, "xaaaaaay"),
            [Match {
                range: 1..7,
                cost: Cost::Repeat {
                    block_len: 1,
                    count: 6
                }
            }]
        );
    }
    #[test]
    fn keyboard_patterns() {
        assert!(detects(detect_keyboard_patterns, "QwErTy!"));
        assert!(detects(detect_keyboard_patterns, "zaq1"));
        assert!(!detects(detect_keyboard_patterns, "x9v2"));
        assert_eq!(longest(detect_keyboard_patterns, "!qwertyui"), 1..9);
    }
    #[test]
    fn common_words() {
        assert!(detects(detect_common_words, "PASSWORD!"));
        assert!(detects(detect_common_words, "MiContraseña"));
        assert!(!detects(detect_common_words, "zK9*Xf2"));
    }
    #[test]
    fn common_words_cost_their_rank_and_capitalization() {
        assert_eq!(bits(&matches(detect_common_words, "password")[0]), 0.0);
        assert_eq!(bits(&matches(detect_common_words, "Password")[0]), 1.0);
        assert_eq!(bits(&matches(detect_common_words, "passwd")[0]), 1.0);
    }
    #[test]
    fn dates() {
        assert!(detects(detect_dates, "2026"));
        assert!(detects(detect_dates, "29/02/2024"));
        assert!(detects(detect_dates, "29/02/2400"));
        assert!(!detects(detect_dates, "31/02/2401"));
        assert!(!detects(detect_dates, "7294"));
        assert!(valid_date(Some(2024), Some(2), Some(29)));
        assert!(!valid_date(Some(2023), Some(2), Some(29)));
    }
    #[test]
    fn full_dates_cost_more_than_their_year() {
        let found = matches(detect_dates, "29/02/2024");
        let year = found.iter().find(|m| m.range == (6..10)).expect("year");
        let date = found.iter().find(|m| m.range == (0..10)).expect("date");
        assert!(bits(date) > bits(year));
    }
    #[test]
    fn repeated_patterns() {
        assert!(detects(detect_repeated_patterns, "xabcabc!"));
        assert!(detects(detect_repeated_patterns, "1212"));
        assert!(!detects(detect_repeated_patterns, "aaaaaa"));
        assert!(!detects(detect_repeated_patterns, "abcabd"));
        assert!(
            matches(detect_repeated_patterns, "ababab").contains(&Match {
                range: 0..6,
                cost: Cost::Repeat {
                    block_len: 2,
                    count: 3
                }
            })
        );
    }
    #[test]
    fn leetspeak() {
        assert!(detects(detect_leetspeak, "P@ssw0rd!"));
        assert!(detects(detect_leetspeak, "Adm1n"));
        assert!(!detects(detect_leetspeak, "password"));
        assert!(!detects(detect_leetspeak, "zK9*Xf2"));
    }
    #[test]
    fn substitutions_add_variants_to_the_word() {
        let plain = bits(&matches(detect_common_words, "password")[0]);
        let leet = bits(&matches(detect_leetspeak, "p@ssw0rd")[0]);
        assert_eq!(leet, plain + 2.0);
    }
}
