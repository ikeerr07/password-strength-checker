//! Guess-based strength model.
//!
//! Each detector reports matches with the number of guesses an attacker who
//! knows that pattern would need, as a base-2 logarithm. The password is then
//! split into the cheapest sequence of matches and brute-forced characters, as
//! an attacker would try the cheapest explanation first. The approach follows
//! zxcvbn (Wheeler, USENIX Security 2016), simplified: segments are combined
//! without the ordering term, and short matches have a minimum cost instead.

use std::ops::Range;

/// Minimum guesses for a match that does not span the whole password, so that
/// splitting a password into many cheap pieces is not free.
const MIN_SUBMATCH_GUESSES: f64 = 50.0;

/// Year used to measure how predictable a year is. Recent years are guessed
/// first. Update it with each release; a stale value only shifts year costs
/// slightly.
pub(crate) const REFERENCE_YEAR: u32 = 2026;

/// Minimum spread of years an attacker tries around the reference year.
pub(crate) const MIN_YEAR_SPACE: u32 = 20;

/// How many guesses a match needs, as a base-2 logarithm.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Cost {
    /// A fixed number of guesses.
    Bits(f64),
    /// `count` adjacent copies of the block that starts the match. The block
    /// is priced by the same model, plus the number of copies.
    Repeat { block_len: usize, count: usize },
}

/// A detected pattern: the scalar positions it covers and its cost.
#[derive(Clone, Debug, PartialEq)]
pub struct Match {
    pub range: Range<usize>,
    pub cost: Cost,
}

impl Match {
    pub fn bits(range: Range<usize>, guesses: f64) -> Self {
        Self {
            range,
            cost: Cost::Bits(guesses.max(1.0).log2()),
        }
    }
}

/// The cheapest way to guess a password.
#[derive(Debug, PartialEq)]
pub(crate) struct Estimate {
    /// Base-2 logarithm of the guesses needed.
    pub bits: f64,
    /// Indices of the matches it uses, including those inside repeated blocks.
    pub used: Vec<usize>,
}

/// Fewest bits needed to guess `len` scalars given the detected matches, where
/// a character outside every match costs `bits_per_char`.
pub(crate) fn cheapest_split(matches: &[Match], len: usize, bits_per_char: f64) -> Estimate {
    let mut by_end: Vec<Vec<usize>> = vec![Vec::new(); len + 1];
    for (index, found) in matches.iter().enumerate() {
        debug_assert!(found.range.start < found.range.end && found.range.end <= len);
        by_end[found.range.end].push(index);
    }
    cheapest(0..len, matches, &by_end, bits_per_char)
}

fn cheapest(
    span: Range<usize>,
    matches: &[Match],
    by_end: &[Vec<usize>],
    bits_per_char: f64,
) -> Estimate {
    let floor = MIN_SUBMATCH_GUESSES.log2();
    // best[i] is the cheapest way to guess the first i scalars of the span;
    // choice[i] is the match that ends there in it, if any, with the matches
    // used inside its repeated block.
    let mut best = vec![0.0; span.len() + 1];
    let mut choice: Vec<Option<(usize, Vec<usize>)>> = vec![None; span.len() + 1];
    for end in span.start + 1..=span.end {
        let offset = end - span.start;
        best[offset] = best[offset - 1] + bits_per_char;
        for &index in &by_end[end] {
            let found = &matches[index];
            if found.range.start < span.start {
                continue;
            }
            let (mut bits, inner) = match found.cost {
                Cost::Bits(bits) => (bits, Vec::new()),
                Cost::Repeat { block_len, count } => {
                    let block = found.range.start..found.range.start + block_len;
                    let block = cheapest(block, matches, by_end, bits_per_char);
                    (block.bits + (count as f64).log2(), block.used)
                }
            };
            if found.range != span {
                bits = bits.max(floor);
            }
            let cost = best[found.range.start - span.start] + bits;
            if cost < best[offset] {
                best[offset] = cost;
                choice[offset] = Some((index, inner));
            }
        }
    }
    let mut used = Vec::new();
    let mut offset = span.len();
    while offset > 0 {
        match choice[offset].take() {
            Some((index, inner)) => {
                used.push(index);
                used.extend(inner);
                offset = matches[index].range.start - span.start;
            }
            None => offset -= 1,
        }
    }
    Estimate {
        bits: best[span.len()],
        used,
    }
}

/// `n` choose `k`, as a float to avoid overflow in long inputs.
fn choose(n: usize, k: usize) -> f64 {
    if k > n {
        return 0.0;
    }
    let k = k.min(n - k);
    (0..k).fold(1.0, |acc, i| acc * (n - i) as f64 / (i + 1) as f64)
}

/// Variants an attacker tries for the capitalization of a dictionary word:
/// all lowercase is free, a capital at either end or all capitals doubles the
/// cost, and other mixes count every placement of the minority case.
pub(crate) fn uppercase_variations(word: &[char]) -> f64 {
    let upper = word.iter().filter(|c| c.is_uppercase()).count();
    let lower = word.iter().filter(|c| c.is_lowercase()).count();
    if upper == 0 {
        return 1.0;
    }
    let first_only = word.first().is_some_and(|c| c.is_uppercase()) && upper == 1;
    let last_only = word.last().is_some_and(|c| c.is_uppercase()) && upper == 1;
    if lower == 0 || first_only || last_only {
        return 2.0;
    }
    (1..=upper.min(lower))
        .map(|i| choose(upper + lower, i))
        .sum()
}

/// Variants for leetspeak substitutions: for each substituted character, every
/// placement of substituted and plain occurrences of the letter it replaces.
/// `pairs` holds one `(substituted, letter)` entry per scalar of the word.
pub(crate) fn substitution_variations(pairs: &[(char, char)]) -> f64 {
    let mut seen: Vec<(char, char)> = Vec::new();
    let mut variations = 1.0;
    for &(original, letter) in pairs {
        if original == letter || seen.contains(&(original, letter)) {
            continue;
        }
        seen.push((original, letter));
        let substituted = pairs
            .iter()
            .filter(|&&pair| pair == (original, letter))
            .count();
        let plain = pairs
            .iter()
            .filter(|&&(o, l)| o == letter && l == letter)
            .count();
        variations *= if plain == 0 {
            2.0
        } else {
            (1..=substituted.min(plain))
                .map(|i| choose(substituted + plain, i))
                .sum()
        };
    }
    variations
}

/// Guesses for a year: its distance from the reference year, with a minimum.
pub(crate) fn year_guesses(year: u32) -> f64 {
    f64::from(year.abs_diff(REFERENCE_YEAR).max(MIN_YEAR_SPACE))
}

#[cfg(test)]
mod tests {
    use super::*;

    const BITS: f64 = 4.0;

    fn bits(range: Range<usize>, bits: f64) -> Match {
        Match {
            range,
            cost: Cost::Bits(bits),
        }
    }

    #[test]
    fn without_matches_every_character_is_brute_forced() {
        assert_eq!(cheapest_split(&[], 5, BITS).bits, 20.0);
        assert_eq!(cheapest_split(&[], 0, BITS).bits, 0.0);
    }

    #[test]
    fn a_match_spanning_the_whole_password_has_no_floor() {
        assert_eq!(cheapest_split(&[bits(0..8, 0.0)], 8, BITS).bits, 0.0);
    }

    #[test]
    fn partial_matches_pay_at_least_the_floor() {
        let result = cheapest_split(&[bits(0..8, 0.0)], 9, BITS).bits;
        assert!((result - (MIN_SUBMATCH_GUESSES.log2() + BITS)).abs() < 1e-9);
    }

    #[test]
    fn picks_the_cheapest_combination_of_overlapping_matches() {
        // 0..6 is cheap on its own; 0..4 + 4..8 is cheaper than 0..6 + 2 chars.
        let matches = [bits(0..6, 7.0), bits(0..4, 6.0), bits(4..8, 6.0)];
        assert_eq!(
            cheapest_split(&matches, 8, BITS),
            Estimate {
                bits: 12.0,
                used: vec![2, 1],
            }
        );
    }

    #[test]
    fn unused_matches_are_left_out() {
        // Two characters of brute force (8 bits) beat a 30-bit match.
        assert!(cheapest_split(&[bits(0..2, 30.0)], 2, BITS).used.is_empty());
    }

    #[test]
    fn never_costs_more_than_brute_force() {
        assert_eq!(cheapest_split(&[bits(0..2, 30.0)], 2, BITS).bits, 8.0);
    }

    #[test]
    fn repeats_price_the_block_and_the_number_of_copies() {
        let repeat = Match {
            range: 0..12,
            cost: Cost::Repeat {
                block_len: 6,
                count: 2,
            },
        };
        let word = bits(0..6, 10.0);
        assert_eq!(
            cheapest_split(&[repeat, word], 12, BITS),
            Estimate {
                bits: 11.0,
                used: vec![0, 1],
            }
        );
    }

    #[test]
    fn capitalization_variants() {
        let chars = |s: &str| s.chars().collect::<Vec<_>>();
        assert_eq!(uppercase_variations(&chars("password")), 1.0);
        assert_eq!(uppercase_variations(&chars("Password")), 2.0);
        assert_eq!(uppercase_variations(&chars("passworD")), 2.0);
        assert_eq!(uppercase_variations(&chars("PASSWORD")), 2.0);
        assert_eq!(uppercase_variations(&chars("1234")), 1.0);
        // Two capitals among eight letters: C(8,1) + C(8,2).
        assert_eq!(uppercase_variations(&chars("PaSsword")), 36.0);
    }

    #[test]
    fn substitution_variants() {
        // Only substituted: doubles the cost.
        assert_eq!(substitution_variations(&[('@', 'a'), ('b', 'b')]), 2.0);
        // One '@' and one plain 'a': C(2,1).
        assert_eq!(substitution_variations(&[('@', 'a'), ('a', 'a')]), 2.0);
        // Two different substitutions multiply.
        assert_eq!(substitution_variations(&[('@', 'a'), ('0', 'o')]), 4.0);
        assert_eq!(substitution_variations(&[('a', 'a')]), 1.0);
    }

    #[test]
    fn recent_years_are_cheaper() {
        assert_eq!(year_guesses(REFERENCE_YEAR), f64::from(MIN_YEAR_SPACE));
        assert_eq!(year_guesses(1950), 76.0);
        assert!(year_guesses(1990) < year_guesses(1920));
    }
}
