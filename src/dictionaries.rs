//! Ranked word lists for the dictionary detectors.
//!
//! Each list holds one lowercase word per line, most frequent first; the line
//! number is the word's guess rank. The lists are built by
//! `scripts/build_dictionaries.py`; their sources and licenses are in
//! `data/SOURCES.md`. Without the `dictionaries` feature only the short
//! built-in list is available.

use std::collections::HashMap;
use std::sync::OnceLock;

/// Shortest word the dictionaries contain, in Unicode scalars.
pub(crate) const MIN_WORD_LEN: usize = 4;

pub(crate) struct Dictionary {
    words: &'static str,
    index: OnceLock<Index>,
}

struct Index {
    ranks: HashMap<&'static str, usize>,
    longest: usize,
}

impl Dictionary {
    const fn new(words: &'static str) -> Self {
        Self {
            words,
            index: OnceLock::new(),
        }
    }

    fn index(&self) -> &Index {
        self.index.get_or_init(|| {
            let mut ranks = HashMap::new();
            let mut longest = 0;
            for (position, word) in self.words.lines().enumerate() {
                longest = longest.max(word.chars().count());
                ranks.entry(word).or_insert(position + 1);
            }
            Index { ranks, longest }
        })
    }

    /// Rank of a lowercase word, starting at 1 for the most likely one.
    pub(crate) fn rank(&self, word: &str) -> Option<usize> {
        self.index().ranks.get(word).copied()
    }

    /// Length of the longest word, in Unicode scalars.
    pub(crate) fn longest(&self) -> usize {
        self.index().longest
    }
}

/// Spanish and generic terms not covered by the leaked-password list. They
/// rank first because they are among the first guesses for Spanish speakers.
static BUILT_IN: Dictionary = Dictionary::new(
    "password\npasswd\nadmin\nadministrator\nwelcome\nletmein\nqwerty\niloveyou\nmonkey\n\
     dragon\nfootball\nsunshine\ncontraseña\ncontrasena\nusuario\nhola\nsecret\ndefault\n\
     123456\n12345678\n000000\n",
);

#[cfg(feature = "dictionaries")]
mod lists {
    use super::Dictionary;

    pub static PASSWORDS: Dictionary = Dictionary::new(include_str!("../data/passwords.txt"));
    pub static ENGLISH_WORDS: Dictionary =
        Dictionary::new(include_str!("../data/english_words.txt"));
    pub static SPANISH_NAMES: Dictionary =
        Dictionary::new(include_str!("../data/spanish_names.txt"));
    pub static SPANISH_SURNAMES: Dictionary =
        Dictionary::new(include_str!("../data/spanish_surnames.txt"));
    pub static US_NAMES: Dictionary = Dictionary::new(include_str!("../data/us_names.txt"));
    pub static US_SURNAMES: Dictionary = Dictionary::new(include_str!("../data/us_surnames.txt"));
}

/// Leaked and default passwords.
#[cfg(feature = "dictionaries")]
pub(crate) static COMMON_PASSWORDS: &[&Dictionary] = &[&BUILT_IN, &lists::PASSWORDS];
#[cfg(not(feature = "dictionaries"))]
pub(crate) static COMMON_PASSWORDS: &[&Dictionary] = &[&BUILT_IN];

/// Frequent English words.
#[cfg(feature = "dictionaries")]
pub(crate) static WORDS: &[&Dictionary] = &[&lists::ENGLISH_WORDS];
#[cfg(not(feature = "dictionaries"))]
pub(crate) static WORDS: &[&Dictionary] = &[];

/// First names and surnames from Spain and the United States.
#[cfg(feature = "dictionaries")]
pub(crate) static NAMES: &[&Dictionary] = &[
    &lists::SPANISH_NAMES,
    &lists::SPANISH_SURNAMES,
    &lists::US_NAMES,
    &lists::US_SURNAMES,
];
#[cfg(not(feature = "dictionaries"))]
pub(crate) static NAMES: &[&Dictionary] = &[];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranks_start_at_one_in_file_order() {
        assert_eq!(BUILT_IN.rank("password"), Some(1));
        assert_eq!(BUILT_IN.rank("contraseña"), Some(13));
        assert_eq!(BUILT_IN.rank("absent"), None);
        assert_eq!(BUILT_IN.longest(), 13);
    }

    #[cfg(feature = "dictionaries")]
    #[test]
    fn lists_are_lowercase_without_short_or_duplicate_words() {
        let all = [COMMON_PASSWORDS, WORDS, NAMES].concat();
        for dictionary in all.iter().skip(1) {
            let words: Vec<_> = dictionary.words.lines().collect();
            assert!(!words.is_empty());
            for word in &words {
                assert!(word.chars().count() >= MIN_WORD_LEN, "{word}");
                assert_eq!(word.to_lowercase(), *word);
            }
            assert_eq!(dictionary.index().ranks.len(), words.len());
        }
    }
}
