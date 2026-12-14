#[derive(Debug)]
/// Classification of the number of character categories present.
pub enum ComplexityStatus {
    None,
    VeryLow,
    Low,
    Medium,
    High,
}

/// Character categories present in the input.
pub struct CharFlags {
    pub uppercase: bool,
    pub lowercase: bool,
    pub numbers: bool,
    pub special_char: bool,
}

#[derive(Default)]
/// Number of occurrences in each character category.
pub struct CharacterCounts {
    pub uppercase: usize,
    pub lowercase: usize,
    pub numbers: usize,
    pub symbols: usize,
}

/// Character counts, presence flags, and classification.
pub struct ComplexityResult {
    pub flags: CharFlags,
    pub counts: CharacterCounts,
    pub score: usize,
    pub status: ComplexityStatus,
}

pub fn complexity(password: &str) -> ComplexityResult {
    let mut counts = CharacterCounts::default();
    for character in password.chars() {
        counts.uppercase += usize::from(character.is_uppercase());
        counts.lowercase += usize::from(character.is_lowercase());
        counts.numbers += usize::from(character.is_numeric());
        counts.symbols += usize::from(character.is_ascii_punctuation());
    }

    let flags = CharFlags {
        uppercase: counts.uppercase > 0,
        lowercase: counts.lowercase > 0,
        numbers: counts.numbers > 0,
        special_char: counts.symbols > 0,
    };
    let score = [
        flags.uppercase,
        flags.lowercase,
        flags.numbers,
        flags.special_char,
    ]
    .into_iter()
    .filter(|&present| present)
    .count();
    let status = match score {
        0 => ComplexityStatus::None,
        1 => ComplexityStatus::VeryLow,
        2 => ComplexityStatus::Low,
        3 => ComplexityStatus::Medium,
        4 => ComplexityStatus::High,
        _ => unreachable!("Invalid complexity score"),
    };

    ComplexityResult {
        flags,
        counts,
        score,
        status,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn counts_categories_not_characters() {
        for (password, score) in [("", 0), ("aaaa", 1), ("Ab", 2), ("Ab1", 3), ("Ab1!", 4)] {
            assert_eq!(complexity(password).score, score);
        }
    }
    #[test]
    fn flags() {
        let result = complexity("Ab1!");
        assert!(
            result.flags.uppercase
                && result.flags.lowercase
                && result.flags.numbers
                && result.flags.special_char
        );
        assert_eq!(format!("{:?}", result.status), "High");
    }
}
