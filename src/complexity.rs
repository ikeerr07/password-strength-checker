#[derive(Debug)]
pub enum ComplexityStatus {
    None,
    VeryLow,
    Low,
    Medium,
    High,
}

pub struct CharFlags {
    pub uppercase: bool,
    pub lowercase: bool,
    pub numbers: bool,
    pub special_char: bool,
}

pub struct ComplexityResult {
    pub flags: CharFlags,
    pub score: usize,
    pub status: ComplexityStatus,
}

pub fn complexity(password: &str) -> ComplexityResult {
    let mut hardness = CharFlags {
        uppercase: false,
        lowercase: false,
        numbers: false,
        special_char: false,
    };

    for character in password.chars() {
        if character.is_uppercase() {
            hardness.uppercase = true;
        }

        if character.is_lowercase() {
            hardness.lowercase = true;
        }

        if character.is_numeric() {
            hardness.numbers = true;
        }

        if character.is_ascii_punctuation() {
            hardness.special_char = true;
        }
    }

    let score = score_complexity(&hardness);

    let status = match score {
        0 => ComplexityStatus::None,
        1 => ComplexityStatus::VeryLow,
        2 => ComplexityStatus::Low,
        3 => ComplexityStatus::Medium,
        4 => ComplexityStatus::High,
        _ => unreachable!("Invalid complexity score"),
    };

    ComplexityResult {
        flags: hardness,
        score,
        status,
    }
}

fn score_complexity(hardness: &CharFlags) -> usize {
    let mut score = 0;

    if hardness.uppercase {
        score += 1;
    }

    if hardness.lowercase {
        score += 1;
    }

    if hardness.numbers {
        score += 1;
    }

    if hardness.special_char {
        score += 1;
    }

    score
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
