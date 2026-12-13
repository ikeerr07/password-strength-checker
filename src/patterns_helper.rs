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

// Four or more adjacent ASCII digits in ascending or descending order.
pub fn detect_numeric_sequences(password: &str) -> bool {
    let chars: Vec<char> = password.chars().collect();
    for window in chars.windows(4) {
        if window.iter().all(|n| n.is_ascii_digit()) {
            let numbers: Vec<u32> = window.iter().map(|n| n.to_digit(10).unwrap()).collect();
            if detect_sequence(&numbers) {
                return true;
            }
        }
    }
    false
}

// Shared by the numeric and alphabetic detectors.
fn detect_sequence(numbers: &[u32]) -> bool {
    if numbers.len() < 4 {
        return false;
    }
    let ascending = numbers
        .windows(2)
        .all(|n| n[0].checked_add(1) == Some(n[1]));
    let descending = numbers
        .windows(2)
        .all(|n| n[1].checked_add(1) == Some(n[0]));
    ascending || descending
}

// Four adjacent ASCII letters, ignoring case.
pub fn detect_alphabetic_sequences(password: &str) -> bool {
    let chars: Vec<char> = password.chars().collect();
    for window in chars.windows(4) {
        if window.iter().all(|c| c.is_ascii_alphabetic()) {
            let numbers: Vec<u32> = window
                .iter()
                .map(|c| c.to_ascii_lowercase() as u32)
                .collect();
            if detect_sequence(&numbers) {
                return true;
            }
        }
    }
    false
}

// Four identical consecutive Unicode scalar values.
pub fn detect_repeated_chars(password: &str) -> bool {
    let chars: Vec<char> = password.chars().collect();
    chars
        .windows(4)
        .any(|window| window.iter().all(|c| *c == window[0]))
}

// Horizontal keyboard rows and selected vertical/diagonal paths.
pub fn detect_keyboard_patterns(password: &str) -> bool {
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
    let normalized = password.to_lowercase();
    PATHS.iter().any(|path| {
        let chars: Vec<char> = path.chars().collect();
        chars.windows(4).any(|window| {
            let forward: String = window.iter().copied().collect();
            let backward: String = window.iter().rev().copied().collect();
            normalized.contains(forward.as_str()) || normalized.contains(backward.as_str())
        })
    })
}

// Small built-in dictionary; this is not a breached-password database.
pub fn detect_common_words(password: &str) -> bool {
    let normalized = password.to_lowercase();
    COMMON_WORDS.iter().any(|word| normalized.contains(*word))
}

// Potential years (1900–2099) and valid calendar dates in numeric formats.
pub fn detect_dates(password: &str) -> bool {
    let chars: Vec<char> = password.chars().collect();
    let year_found = chars
        .windows(4)
        .any(|w| parse_digits(w).is_some_and(|year| (1900..=2099).contains(&year)));
    let compact_date = chars.windows(8).any(|w| {
        valid_date(
            parse_digits(&w[0..4]),
            parse_digits(&w[4..6]),
            parse_digits(&w[6..8]),
        ) || valid_date(
            parse_digits(&w[4..8]),
            parse_digits(&w[2..4]),
            parse_digits(&w[0..2]),
        )
    });
    let separated_date = chars.windows(10).any(|w| {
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
    });
    year_found || compact_date || separated_date
}

fn parse_digits(chars: &[char]) -> Option<u32> {
    if chars.is_empty() || !chars.iter().all(|c| c.is_ascii_digit()) {
        return None;
    }
    chars.iter().collect::<String>().parse().ok()
}

fn is_separator(c: char) -> bool {
    matches!(c, '-' | '/' | '.')
}

fn valid_date(year: Option<u32>, month: Option<u32>, day: Option<u32>) -> bool {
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
pub fn detect_repeated_patterns(password: &str) -> bool {
    let chars: Vec<char> = password.chars().collect();
    for size in 2..=8 {
        for window in chars.windows(size * 2) {
            let first = &window[..size];
            let second = &window[size..];
            if first == second && first.iter().any(|c| *c != first[0]) {
                return true;
            }
        }
    }
    false
}

// Detect common words obscured by predictable substitutions.
pub fn detect_leetspeak(password: &str) -> bool {
    let original = password.to_lowercase();
    let normalized: String = original
        .chars()
        .map(|c| match c {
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
        })
        .collect();
    COMMON_WORDS
        .iter()
        .any(|word| !original.contains(*word) && normalized.contains(*word))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numeric_sequences() {
        for password in ["Hola1234!", "9876", "3210", "0123", "1829abc1234"] {
            assert!(detect_numeric_sequences(password));
        }
        for password in ["1829", "1111", "123", "12ab34", "", "９８７６", "7890"] {
            assert!(!detect_numeric_sequences(password));
        }
    }
    #[test]
    fn alphabetic_sequences() {
        for password in ["aBcD", "ZYXW", "!mnop5"] {
            assert!(detect_alphabetic_sequences(password));
        }
        for password in ["abXd", "abc", "aaaa", "ab12cd", "ñopq"] {
            assert!(!detect_alphabetic_sequences(password));
        }
    }
    #[test]
    fn repeated_chars() {
        assert!(detect_repeated_chars("xAAAA!"));
        assert!(detect_repeated_chars("😊😊😊😊"));
        assert!(!detect_repeated_chars("aaa"));
        assert!(!detect_repeated_chars("aAaA"));
    }
    #[test]
    fn keyboard_patterns() {
        assert!(detect_keyboard_patterns("QwErTy!"));
        assert!(detect_keyboard_patterns("zaq1"));
        assert!(!detect_keyboard_patterns("x9v2"));
    }
    #[test]
    fn common_words() {
        assert!(detect_common_words("PASSWORD!"));
        assert!(detect_common_words("MiContraseña"));
        assert!(!detect_common_words("zK9*Xf2"));
    }
    #[test]
    fn dates() {
        assert!(detect_dates("2026"));
        assert!(detect_dates("29/02/2024"));
        assert!(detect_dates("29/02/2400"));
        assert!(!detect_dates("31/02/2401"));
        assert!(!detect_dates("7294"));
        assert!(valid_date(Some(2024), Some(2), Some(29)));
        assert!(!valid_date(Some(2023), Some(2), Some(29)));
    }
    #[test]
    fn repeated_patterns() {
        assert!(detect_repeated_patterns("xabcabc!"));
        assert!(detect_repeated_patterns("1212"));
        assert!(!detect_repeated_patterns("aaaaaa"));
        assert!(!detect_repeated_patterns("abcabd"));
    }
    #[test]
    fn leetspeak() {
        assert!(detect_leetspeak("P@ssw0rd!"));
        assert!(detect_leetspeak("Adm1n"));
        assert!(!detect_leetspeak("password"));
        assert!(!detect_leetspeak("zK9*Xf2"));
    }
}
