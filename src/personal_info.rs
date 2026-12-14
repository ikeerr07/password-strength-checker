use std::fmt;

use secrecy::{ExposeSecret, SecretBox};
use zeroize::Zeroizing;

use crate::patterns_helper::{leet_character, valid_date};

const MIN_TEXT_CHARACTERS: usize = 4;
const DATE_SEPARATORS: [char; 3] = ['-', '/', '.'];

/// Optional input for local matching. It is not retained in the analysis result.
#[derive(Default)]
pub struct PersonalInfo {
    pub name: SecretBox<String>,
    pub birth_date: SecretBox<String>,
    pub username: SecretBox<String>,
    pub email: SecretBox<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum PersonalInfoKind {
    Name,
    BirthDate,
    Username,
    Email,
}

impl fmt::Display for PersonalInfoKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Name => "Name or surname",
            Self::BirthDate => "Birth date",
            Self::Username => "Username",
            Self::Email => "Email address",
        })
    }
}

/// Outcomes contain categories only, without any text from the inputs.
#[derive(Debug, PartialEq, Eq)]
pub enum PersonalInfoResult {
    Skipped,
    NoMatch,
    Detected(Vec<PersonalInfoKind>),
}

impl fmt::Display for PersonalInfoResult {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Skipped => {
                formatter.write_str("Not checked. No usable personal details were provided.")
            }
            Self::NoMatch => formatter.write_str("No matches in the personal details provided."),
            Self::Detected(kinds) => {
                for kind in kinds {
                    writeln!(formatter, "- {kind}")?;
                }
                formatter.write_str("Choose a password without these personal details.")
            }
        }
    }
}

pub(crate) fn detect(password: &str, info: &PersonalInfo) -> PersonalInfoResult {
    let name = info.name.expose_secret();
    let birth_date = info.birth_date.expose_secret();
    let username = info.username.expose_secret();
    let email_address = info.email.expose_secret().trim();
    if [
        name.as_str(),
        birth_date.as_str(),
        username.as_str(),
        email_address,
    ]
    .into_iter()
    .all(|value| value.trim().is_empty())
    {
        return PersonalInfoResult::Skipped;
    }

    let lowercase = Zeroizing::new(password.to_lowercase());
    let plain = compact(&lowercase, false);
    let leet = compact(&lowercase, true);
    drop(lowercase);
    let matches_text = |text: &str| {
        let lowercase = Zeroizing::new(text.trim().to_lowercase());
        let candidate = compact(&lowercase, false);
        (candidate.chars().count() >= MIN_TEXT_CHARACTERS).then(|| {
            plain.contains(candidate.as_str()) || leet.contains(compact(&lowercase, true).as_str())
        })
    };
    let names = match_terms(
        std::iter::once(name.as_str())
            .chain(name.split(|character: char| !character.is_alphabetic())),
        matches_text,
    );

    let email = email_address.split_once('@').and_then(|(local, domain)| {
        if local.is_empty()
            || domain.is_empty()
            || domain.contains('@')
            || email_address.chars().any(char::is_whitespace)
        {
            return None;
        }
        match (matches_text(local), matches_text(email_address)) {
            (None, None) => None,
            (local, full) => Some(local.unwrap_or(false) || full.unwrap_or(false)),
        }
    });

    let results = [
        (PersonalInfoKind::Name, names),
        (
            PersonalInfoKind::BirthDate,
            matches_birth_date(password, birth_date),
        ),
        (PersonalInfoKind::Username, matches_text(username)),
        (PersonalInfoKind::Email, email),
    ];
    let mut checked = false;
    let mut matches = Vec::new();
    for (kind, result) in results {
        if let Some(found) = result {
            checked = true;
            if found {
                matches.push(kind);
            }
        }
    }
    if !matches.is_empty() {
        PersonalInfoResult::Detected(matches)
    } else if checked {
        PersonalInfoResult::NoMatch
    } else {
        PersonalInfoResult::Skipped
    }
}

fn compact(text: &str, leetspeak: bool) -> Zeroizing<String> {
    let mut result = Zeroizing::new(String::with_capacity(text.len()));
    result.extend(
        text.chars()
            .map(|character| {
                if leetspeak {
                    leet_character(character)
                } else {
                    character
                }
            })
            .filter(|character| character.is_alphanumeric()),
    );
    result
}

fn match_terms<'a>(
    terms: impl Iterator<Item = &'a str>,
    check: impl Fn(&str) -> Option<bool>,
) -> Option<bool> {
    let mut found = None;
    for term in terms {
        if let Some(matches) = check(term) {
            found = Some(matches);
            if matches {
                break;
            }
        }
    }
    found
}

fn matches_birth_date(password: &str, birth_date: &str) -> Option<bool> {
    let text = birth_date.trim();
    let (year, month, day) = if text.len() == 8 && text.bytes().all(|byte| byte.is_ascii_digit()) {
        // With no separators the input is always YYYYMMDD.
        (&text[..4], &text[4..6], &text[6..])
    } else {
        let separator = text.chars().find(|c| DATE_SEPARATORS.contains(c))?;
        let mut parts = text.split(separator);
        let (first, month, last) = (parts.next()?, parts.next()?, parts.next()?);
        if parts.next().is_some() {
            return None;
        }
        match (first.len(), month.len(), last.len()) {
            (4, 2, 2) => (first, month, last),
            (2, 2, 4) => (last, month, first),
            _ => return None,
        }
    };

    let parse = |field: &str| {
        if field.bytes().all(|byte| byte.is_ascii_digit()) {
            field.parse().ok()
        } else {
            None
        }
    };
    if !valid_date(parse(year), parse(month), parse(day)) {
        return None;
    }
    let password = password.as_bytes();
    Some(contains_date(password, year, month, day) || contains_date(password, day, month, year))
}

fn contains_date(password: &[u8], first: &str, month: &str, last: &str) -> bool {
    let first = first.as_bytes();
    let month = month.as_bytes();
    let last = last.as_bytes();
    let middle = first.len() + month.len();
    password.windows(8).any(|window| {
        window.starts_with(first) && &window[first.len()..middle] == month && window.ends_with(last)
    }) || password.windows(10).any(|window| {
        let separator = window[first.len()];
        matches!(separator, b'-' | b'/' | b'.')
            && window[middle + 1] == separator
            && window.starts_with(first)
            && &window[first.len() + 1..middle + 1] == month
            && window.ends_with(last)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use PersonalInfoKind::{BirthDate, Email, Name, Username};
    use PersonalInfoResult::{Detected, NoMatch, Skipped};

    #[test]
    fn finds_name_parts_and_text_variants() {
        let info = PersonalInfo {
            name: Box::new(String::from("Elena Martín")).into(),
            username: Box::new(String::from("adelfa7")).into(),
            ..Default::default()
        };
        assert_eq!(detect("e-L-3-n-@++", &info), Detected(vec![Name]));
        assert_eq!(detect("MARTÍN_!z9", &info), Detected(vec![Name]));
        assert_eq!(detect("@d3lf@7!!", &info), Detected(vec![Username]));
    }

    #[test]
    fn recognizes_full_calendar_dates_in_either_order() {
        let info = PersonalInfo {
            birth_date: Box::new(String::from("1996-02-29")).into(),
            ..Default::default()
        };
        for password in ["29/02/1996", "X19960229!", "29021996", "-1996.02.29q"] {
            assert_eq!(detect(password, &info), Detected(vec![BirthDate]));
        }
        assert_eq!(detect("11996!", &info), NoMatch);
        let invalid = PersonalInfo {
            birth_date: Box::new(String::from("1997-02-29")).into(),
            ..Default::default()
        };
        assert_eq!(detect("29/02/1997", &invalid), Skipped);
    }

    #[test]
    fn detects_an_email_without_matching_its_domain_alone() {
        let info = PersonalInfo {
            email: Box::new(String::from("lirio@ejemplo.test")).into(),
            ..Default::default()
        };
        assert_eq!(detect("LIRIO@ejemplo.test", &info), Detected(vec![Email]));
        assert_eq!(detect("l1r!0+_99", &info), Detected(vec![Email]));
        assert_eq!(detect("ejemplo.test", &info), NoMatch);
        let short_local = PersonalInfo {
            email: Box::new(String::from("ab@ejemplo.test")).into(),
            ..Default::default()
        };
        assert_eq!(
            detect("ab@ejemplo.test", &short_local),
            Detected(vec![Email])
        );
        assert_eq!(detect("abc!Q9", &short_local), NoMatch);
    }

    #[test]
    fn ignores_short_or_missing_details() {
        assert_eq!(detect("qM9#xL3", &PersonalInfo::default()), Skipped);
        let info = PersonalInfo {
            name: Box::new(String::from("Ana")).into(),
            username: Box::new(String::from("xy")).into(),
            ..Default::default()
        };
        assert_eq!(detect("paranagram", &info), Skipped);
    }
}
