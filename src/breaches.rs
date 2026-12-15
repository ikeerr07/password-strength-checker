use crate::BreachStatus;
use sha1::{Digest, Sha1};
use std::time::Duration;
use zeroize::{Zeroize, Zeroizing};

// PRIVACY.md describes exactly what this module sends and to whom. Update it,
// and the test below, before changing the endpoint, the headers or what the
// request contains.
const RANGE_URL: &str = "https://api.pwnedpasswords.com/range";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_RESPONSE_BYTES: u64 = 128 * 1024;
const PREFIX_LENGTH: usize = 5;
const SUFFIX_LENGTH: usize = 35;

/// A prepared lookup holds only the protected hash fragments required by the range API.
/// The caller can erase the password before running the network request.
pub struct BreachQuery {
    prefix: Zeroizing<String>,
    suffix: Zeroizing<String>,
}

impl BreachQuery {
    pub fn new(password: &str) -> Self {
        const HEX: &[u8; 16] = b"0123456789ABCDEF";
        let mut digest = Sha1::digest(password.as_bytes());
        let mut hex = digest
            .iter()
            .flat_map(|&byte| [HEX[usize::from(byte >> 4)], HEX[usize::from(byte & 15)]])
            .map(char::from);
        let mut prefix = Zeroizing::new(String::with_capacity(PREFIX_LENGTH));
        let mut suffix = Zeroizing::new(String::with_capacity(SUFFIX_LENGTH));
        prefix.extend(hex.by_ref().take(PREFIX_LENGTH));
        suffix.extend(hex);
        digest.as_mut_slice().zeroize();
        Self { prefix, suffix }
    }

    pub fn lookup(self) -> BreachStatus {
        self.lookup_with(fetch_range)
    }

    fn lookup_with(self, fetch: impl FnOnce(&str) -> Option<String>) -> BreachStatus {
        let response = fetch(&self.prefix).map(Zeroizing::new);
        match response.and_then(|body| has_match(&body, &self.suffix)) {
            Some(true) => BreachStatus::Found,
            Some(false) => BreachStatus::NoMatch,
            None => BreachStatus::Unavailable,
        }
    }
}

pub fn check_breaches(password: &str, enabled: bool) -> BreachStatus {
    if enabled {
        BreachQuery::new(password).lookup()
    } else {
        BreachStatus::Skipped
    }
}

/// Identifies the application, as the Pwned Passwords API recommends.
const USER_AGENT: &str = concat!("password-strength-checker/", env!("CARGO_PKG_VERSION"));

fn fetch_range(prefix: &str) -> Option<String> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .https_only(true)
        .max_redirects(0)
        .timeout_global(Some(REQUEST_TIMEOUT))
        .build()
        .into();
    let mut response = agent
        .get(format!("{RANGE_URL}/{prefix}"))
        .header("Add-Padding", "true")
        .header("User-Agent", USER_AGENT)
        .call()
        .ok()?;
    if response.status() != 200 {
        return None;
    }
    response
        .body_mut()
        .with_config()
        .limit(MAX_RESPONSE_BYTES)
        .read_to_string()
        .ok()
}

fn has_match(body: &str, suffix: &str) -> Option<bool> {
    if body.is_empty() {
        return None;
    }

    let mut found = false;
    for line in body.lines() {
        let (candidate, count) = line.split_once(':')?;
        if candidate.len() != SUFFIX_LENGTH
            || !candidate.bytes().all(|byte| byte.is_ascii_hexdigit())
            || !count.bytes().all(|byte| byte.is_ascii_digit())
        {
            return None;
        }
        let count = count.parse::<u64>().ok()?;
        found |= count > 0 && candidate.eq_ignore_ascii_case(suffix);
    }
    Some(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWORD: &str = "  ÁbC 密碼  ";
    const PREFIX: &str = "8776E";
    const SUFFIX: &str = "D3C39E2D7C58A8E84257663F96333F778F4";
    const OTHER_SUFFIX: &str = "00000000000000000000000000000000000";

    #[test]
    fn sends_only_the_prefix_of_the_exact_password_and_finds_a_match() {
        let status = BreachQuery::new(PASSWORD).lookup_with(|prefix| {
            assert_eq!(prefix, PREFIX);
            Some(format!(
                "{OTHER_SUFFIX}:3\r\n{}:42\r\n",
                SUFFIX.to_ascii_lowercase()
            ))
        });
        assert_eq!(status, BreachStatus::Found);
    }

    #[test]
    fn prepared_lookup_works_after_the_input_is_dropped() {
        let query = {
            let password = secrecy::SecretBox::new(Box::new(PASSWORD.to_owned()));
            BreachQuery::new(secrecy::ExposeSecret::expose_secret(&password))
        };
        let status = query.lookup_with(|prefix| {
            assert_eq!(prefix, PREFIX);
            Some(format!("{SUFFIX}:1\r\n"))
        });
        assert_eq!(status, BreachStatus::Found);
    }

    #[test]
    fn ignores_padding_and_unrelated_suffixes() {
        for body in [
            format!("{OTHER_SUFFIX}:1\r\n"),
            format!("{SUFFIX}:0\r\n{OTHER_SUFFIX}:1\r\n"),
        ] {
            let status = BreachQuery::new(PASSWORD).lookup_with(|_| Some(body));
            assert_eq!(status, BreachStatus::NoMatch);
        }
    }

    #[test]
    fn reports_transport_failure_as_unavailable() {
        assert_eq!(
            BreachQuery::new(PASSWORD).lookup_with(|_| None),
            BreachStatus::Unavailable
        );
    }

    #[test]
    fn rejects_invalid_responses_even_if_a_match_precedes_invalid_data() {
        for body in [
            String::new(),
            "not a range response".to_owned(),
            format!("{SUFFIX}:"),
            format!("{SUFFIX}:+1"),
            format!("{SUFFIX}:1\r\ninvalid\r\n"),
            format!("G{}:3", &SUFFIX[1..]),
        ] {
            let status = BreachQuery::new(PASSWORD).lookup_with(|_| Some(body));
            assert_eq!(status, BreachStatus::Unavailable);
        }
    }

    #[test]
    fn disabled_check_never_calls_transport() {
        let status = check_breaches(PASSWORD, false);
        assert_eq!(status, BreachStatus::Skipped);
    }

    #[test]
    fn privacy_policy_describes_the_request_that_is_sent() {
        let policy = crate::notices::PRIVACY;
        let host = RANGE_URL
            .trim_start_matches("https://")
            .split('/')
            .next()
            .unwrap();
        assert!(policy.contains(host), "{host}");
        assert!(policy.contains("Add-Padding: true"));
        let agent = USER_AGENT.split('/').next().unwrap();
        assert!(policy.contains(&format!("{agent}/VERSION")));
        assert!(policy.contains(&format!("{agent}/VERSIÓN")));
    }
}
