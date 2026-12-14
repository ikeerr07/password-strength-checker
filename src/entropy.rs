use std::fmt;

use zeroize::Zeroizing;

#[derive(Debug, PartialEq)]
pub struct EntropyAnalysis {
    pub estimated_bits: f64,
    pub pattern_penalty_bits: f64,
    pub adjusted_bits: f64,
}

/// Bits per character when every scalar is drawn uniformly from the alphabet
/// inferred from the password.
pub(crate) fn bits_per_character(password: &str, length: usize) -> f64 {
    (alphabet_size(password, length).max(1) as f64).log2()
}

/// `guess_bits` is the cost of the cheapest split of the password into
/// detected patterns and brute-forced characters. It never exceeds the
/// alphabet-based estimate, because brute-forcing every character is one of
/// the splits considered.
pub(crate) fn estimate(length: usize, bits_per_character: f64, guess_bits: f64) -> EntropyAnalysis {
    let estimated_tenths = (length as f64 * bits_per_character * 10.0).round();
    let adjusted_tenths = (guess_bits * 10.0).round().clamp(0.0, estimated_tenths);

    EntropyAnalysis {
        estimated_bits: estimated_tenths / 10.0,
        pattern_penalty_bits: (estimated_tenths - adjusted_tenths) / 10.0,
        adjusted_bits: adjusted_tenths / 10.0,
    }
}

fn alphabet_size(password: &str, length: usize) -> usize {
    let mut ascii_lowercase = 0;
    let mut ascii_uppercase = 0;
    let mut ascii_digits = 0;
    let mut ascii_punctuation = 0;
    let mut ascii_space = 0;
    let mut other_characters = Zeroizing::new(Vec::new());

    for character in password.chars() {
        match character {
            'a'..='z' => ascii_lowercase = 26,
            'A'..='Z' => ascii_uppercase = 26,
            '0'..='9' => ascii_digits = 10,
            ' ' => ascii_space = 1,
            _ if character.is_ascii_punctuation() => ascii_punctuation = 32,
            _ => {
                if other_characters.is_empty() {
                    other_characters.reserve_exact(length);
                }
                other_characters.push(character);
            }
        }
    }

    other_characters.sort_unstable();
    other_characters.dedup();

    ascii_lowercase
        + ascii_uppercase
        + ascii_digits
        + ascii_punctuation
        + ascii_space
        + other_characters.len()
}

impl fmt::Display for EntropyAnalysis {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "Estimated entropy: {:.1} bits\nPattern penalty:   {:.1} bits\nAdjusted entropy:  {:.1} bits",
            self.estimated_bits, self.pattern_penalty_bits, self.adjusted_bits
        )
    }
}
