use std::{fmt, ops::RangeInclusive};

use secrecy::{ExposeSecretMut, SecretBox};
use zeroize::Zeroizing;

pub const LENGTH_RANGE: RangeInclusive<usize> = 16..=256;
const ALPHANUMERIC: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const SYMBOLS: &[u8] = b"!#$%&()*+,-./:;<=>?@[]^_{|}~";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GenerateOptions {
    pub length: usize,
    pub include_symbols: bool,
}

impl Default for GenerateOptions {
    fn default() -> Self {
        Self {
            length: 24,
            include_symbols: true,
        }
    }
}

#[derive(Debug)]
pub enum GenerateError {
    InvalidLength,
    Randomness(getrandom::Error),
}

impl fmt::Display for GenerateError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidLength => "Password length must be between 16 and 256.",
            Self::Randomness(_) => "Could not obtain secure randomness from the operating system.",
        })
    }
}

impl std::error::Error for GenerateError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidLength => None,
            Self::Randomness(error) => Some(error),
        }
    }
}

pub fn generate(options: GenerateOptions) -> Result<SecretBox<String>, GenerateError> {
    if !LENGTH_RANGE.contains(&options.length) {
        return Err(GenerateError::InvalidLength);
    }
    generate_with(options, getrandom::fill).map_err(GenerateError::Randomness)
}

fn generate_with(
    options: GenerateOptions,
    mut fill_random: impl FnMut(&mut [u8]) -> Result<(), getrandom::Error>,
) -> Result<SecretBox<String>, getrandom::Error> {
    let alphabet_size = ALPHANUMERIC.len()
        + if options.include_symbols {
            SYMBOLS.len()
        } else {
            0
        };
    // Discard the incomplete final group so every index has the same number of inputs.
    let cutoff = 256 / alphabet_size * alphabet_size;
    let mut random = Zeroizing::new([0; 256]);
    let mut password = SecretBox::new(Box::new(String::with_capacity(options.length)));
    let buffer = password.expose_secret_mut();
    while buffer.len() < options.length {
        let remaining = options.length - buffer.len();
        let batch = &mut random[..remaining];
        fill_random(batch)?;
        for &byte in batch.iter() {
            let value = usize::from(byte);
            if value < cutoff {
                let index = value % alphabet_size;
                let character = if index < ALPHANUMERIC.len() {
                    ALPHANUMERIC[index]
                } else {
                    SYMBOLS[index - ALPHANUMERIC.len()]
                };
                buffer.push(char::from(character));
            }
        }
    }
    Ok(password)
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::ExposeSecret;

    #[test]
    fn public_api_rejects_lengths_outside_the_supported_range() {
        for length in [0, 15, 257, usize::MAX] {
            let options = GenerateOptions {
                length,
                ..Default::default()
            };
            assert!(matches!(
                generate(options),
                Err(GenerateError::InvalidLength)
            ));
        }
    }

    #[test]
    fn default_includes_symbols_and_generates_24_characters() {
        let password = generate_with(GenerateOptions::default(), |bytes| {
            bytes.fill(ALPHANUMERIC.len() as u8);
            Ok(())
        })
        .unwrap();
        assert_eq!(password.expose_secret(), &"!".repeat(24));
    }

    #[test]
    fn debug_output_redacts_generated_passwords() {
        let password = generate_with(GenerateOptions::default(), |bytes| {
            bytes.fill(0);
            Ok(())
        })
        .unwrap();
        assert_eq!(password.expose_secret(), &"A".repeat(24));
        assert!(!format!("{password:?}").contains(password.expose_secret()));
    }

    #[test]
    fn minimum_and_maximum_lengths_use_only_the_active_alphabet() {
        for length in [16, 256] {
            for include_symbols in [false, true] {
                let options = GenerateOptions {
                    length,
                    include_symbols,
                };
                let password = generate(options).unwrap();
                let password = password.expose_secret();
                assert_eq!(password.len(), length);
                assert!(password.bytes().all(|byte| {
                    ALPHANUMERIC.contains(&byte) || include_symbols && SYMBOLS.contains(&byte)
                }));
            }
        }
    }

    #[test]
    fn rejects_biased_bytes_and_refills_only_missing_characters() {
        let mut batch_sizes = Vec::new();
        let password = generate_with(
            GenerateOptions {
                length: 16,
                include_symbols: false,
            },
            |bytes| {
                batch_sizes.push(bytes.len());
                bytes.fill(247);
                if batch_sizes.len() == 1 {
                    bytes[0] = 248;
                    bytes[1] = 255;
                }
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(batch_sizes, [16, 2]);
        assert_eq!(password.expose_secret(), &"9".repeat(16));
    }

    #[test]
    fn a_random_source_failure_does_not_return_a_partial_password() {
        let mut calls = 0;
        let result = generate_with(GenerateOptions::default(), |bytes| {
            calls += 1;
            if calls == 1 {
                bytes.fill(0);
                bytes[0] = 255;
                Ok(())
            } else {
                Err(getrandom::Error::UNSUPPORTED)
            }
        });
        assert_eq!(calls, 2);
        assert!(result.is_err());
    }
}
