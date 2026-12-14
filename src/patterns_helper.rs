use std::ops::Range;

use zeroize::Zeroizing;

const COMMON_WORDS: &[&str] = &[
    "password",
    "passwd",
    "admin",
    "administrator",
    "welcome",
    "letmein",
    "qwerty",
    "iloveyou",
    "monkey",
    "dragon",
    "football",
    "sunshine",
    "contraseña",
    "contrasena",
    "usuario",
    "hola",
    "secret",
    "default",
    "123456",
    "12345678",
    "000000",
];

pub struct PatternInput {
    pub(crate) chars: Zeroizing<Vec<char>>,
    lowercase: Zeroizing<String>,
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
        Self {
            chars,
            lowercase,
            lowercase_offsets,
        }
    }

    fn record_text_matches(
        &self,
        needle: &str,
        leetspeak: Option<&str>,
        record: &mut dyn FnMut(Range<usize>),
    ) {
        let text = leetspeak.unwrap_or(&self.lowercase);
        let first_char_len = needle.chars().next().expect("nonempty pattern").len_utf8();
        let mut from = 0;
        while let Some(offset) = text[from..].find(needle) {
            let start = from + offset;
            let end = start + needle.len();
            // Leetspeak substitutions replace one ASCII byte with one ASCII byte.
            if leetspeak.is_none() || self.lowercase[start..end] != *needle {
                // One original scalar can expand to several lowercase scalars.
                let first = self
                    .lowercase_offsets
                    .partition_point(|&offset| offset <= start)
                    - 1;
                let after_last = self
                    .lowercase_offsets
                    .partition_point(|&offset| offset < end);
                record(first..after_last);
            }
            from = start + first_char_len;
        }
    }
}

fn record_windows(
    chars: &[char],
    size: usize,
    is_match: impl Fn(&[char]) -> bool,
    record: &mut dyn FnMut(Range<usize>),
) {
    for (start, window) in chars.windows(size).enumerate() {
        if is_match(window) {
            record(start..start + size);
        }
    }
}

// Four or more adjacent ASCII digits in ascending or descending order.
pub fn detect_numeric_sequences(input: &PatternInput, record: &mut dyn FnMut(Range<usize>)) {
    record_windows(
        &input.chars,
        4,
        |window| window.iter().all(char::is_ascii_digit) && detect_sequence(window, |c| c),
        record,
    );
}

// Shared by the numeric and alphabetic detectors.
fn detect_sequence(chars: &[char], normalize: impl Fn(char) -> char) -> bool {
    let mut steps = chars
        .windows(2)
        .map(|pair| normalize(pair[1]) as i32 - normalize(pair[0]) as i32);
    steps.clone().all(|step| step == 1) || steps.all(|step| step == -1)
}

// Four adjacent ASCII letters, ignoring case.
pub fn detect_alphabetic_sequences(input: &PatternInput, record: &mut dyn FnMut(Range<usize>)) {
    record_windows(
        &input.chars,
        4,
        |window| {
            window.iter().all(char::is_ascii_alphabetic)
                && detect_sequence(window, |c| c.to_ascii_lowercase())
        },
        record,
    );
}

// Four identical consecutive Unicode scalar values.
pub fn detect_repeated_chars(input: &PatternInput, record: &mut dyn FnMut(Range<usize>)) {
    record_windows(
        &input.chars,
        4,
        |window| window.iter().all(|c| *c == window[0]),
        record,
    );
}

// Horizontal keyboard rows and selected vertical/diagonal paths.
pub fn detect_keyboard_patterns(input: &PatternInput, record: &mut dyn FnMut(Range<usize>)) {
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
    for path in PATHS {
        let chars: Vec<char> = path.chars().collect();
        for window in chars.windows(4) {
            let forward: String = window.iter().copied().collect();
            let backward: String = window.iter().rev().copied().collect();
            input.record_text_matches(&forward, None, record);
            input.record_text_matches(&backward, None, record);
        }
    }
}

// Small built-in dictionary; this is not a breached-password database.
pub fn detect_common_words(input: &PatternInput, record: &mut dyn FnMut(Range<usize>)) {
    for word in COMMON_WORDS {
        input.record_text_matches(word, None, record);
    }
}

// Potential years (1900–2099) and valid calendar dates in numeric formats.
pub fn detect_dates(input: &PatternInput, record: &mut dyn FnMut(Range<usize>)) {
    let chars = &input.chars;
    record_windows(
        chars,
        4,
        |w| parse_digits(w).is_some_and(|year| (1900..=2099).contains(&year)),
        record,
    );
    record_windows(
        chars,
        8,
        |w| {
            valid_date(
                parse_digits(&w[0..4]),
                parse_digits(&w[4..6]),
                parse_digits(&w[6..8]),
            ) || valid_date(
                parse_digits(&w[4..8]),
                parse_digits(&w[2..4]),
                parse_digits(&w[0..2]),
            )
        },
        record,
    );
    record_windows(
        chars,
        10,
        |w| {
            (is_separator(w[4])
                && w[4] == w[7]
                && valid_date(
                    parse_digits(&w[0..4]),
                    parse_digits(&w[5..7]),
                    parse_digits(&w[8..10]),
                ))
                || (is_separator(w[2])
                    && w[2] == w[5]
                    && valid_date(
                        parse_digits(&w[6..10]),
                        parse_digits(&w[3..5]),
                        parse_digits(&w[0..2]),
                    ))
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

// Two adjacent copies of a block of 2–8 characters, excluding single-char runs.
pub fn detect_repeated_patterns(input: &PatternInput, record: &mut dyn FnMut(Range<usize>)) {
    for size in 2..=8 {
        record_windows(
            &input.chars,
            size * 2,
            |window| {
                let (first, second) = window.split_at(size);
                first == second && first.iter().any(|c| *c != first[0])
            },
            record,
        );
    }
}

// Detect common words obscured by predictable substitutions.
pub fn detect_leetspeak(input: &PatternInput, record: &mut dyn FnMut(Range<usize>)) {
    let mut normalized = Zeroizing::new(String::with_capacity(input.lowercase.len()));
    normalized.extend(input.lowercase.chars().map(leet_character));
    for word in COMMON_WORDS {
        input.record_text_matches(word, Some(&normalized), record);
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

    fn detects(detector: fn(&PatternInput, &mut dyn FnMut(Range<usize>)), password: &str) -> bool {
        let mut found = false;
        detector(&PatternInput::new(password), &mut |_| found = true);
        found
    }

    #[test]
    fn numeric_sequences() {
        for password in ["Hola1234!", "9876", "3210", "0123", "1829abc1234"] {
            assert!(detects(detect_numeric_sequences, password));
        }
        for password in ["1829", "1111", "123", "12ab34", "", "９８７６", "7890"] {
            assert!(!detects(detect_numeric_sequences, password));
        }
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
    fn repeated_chars() {
        assert!(detects(detect_repeated_chars, "xAAAA!"));
        assert!(detects(detect_repeated_chars, "😊😊😊😊"));
        assert!(!detects(detect_repeated_chars, "aaa"));
        assert!(!detects(detect_repeated_chars, "aAaA"));
    }
    #[test]
    fn keyboard_patterns() {
        assert!(detects(detect_keyboard_patterns, "QwErTy!"));
        assert!(detects(detect_keyboard_patterns, "zaq1"));
        assert!(!detects(detect_keyboard_patterns, "x9v2"));
    }
    #[test]
    fn common_words() {
        assert!(detects(detect_common_words, "PASSWORD!"));
        assert!(detects(detect_common_words, "MiContraseña"));
        assert!(!detects(detect_common_words, "zK9*Xf2"));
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
    fn repeated_patterns() {
        assert!(detects(detect_repeated_patterns, "xabcabc!"));
        assert!(detects(detect_repeated_patterns, "1212"));
        assert!(!detects(detect_repeated_patterns, "aaaaaa"));
        assert!(!detects(detect_repeated_patterns, "abcabd"));
    }
    #[test]
    fn leetspeak() {
        assert!(detects(detect_leetspeak, "P@ssw0rd!"));
        assert!(detects(detect_leetspeak, "Adm1n"));
        assert!(!detects(detect_leetspeak, "password"));
        assert!(!detects(detect_leetspeak, "zK9*Xf2"));
    }
}
