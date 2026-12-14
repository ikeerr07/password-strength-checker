use generator::{generate, GenerateOptions, LENGTH_RANGE};
use rpassword::{prompt_password, read_password};
use std::ffi::OsString;
use std::io::{self, Write};
use std::process::ExitCode;

mod generator;

mod breaches;
mod report;

use breaches::check_breaches;
use password_strength_checker::{evaluate, evaluate_with_personal_info, PersonalInfo};
use report::{report, report_breaches};

const USAGE: &str = "Usage:
  password-strength-checker [--check-breaches] [--personal-info]
  password-strength-checker generate [--length N] [--no-symbols]

Options:
  --check-breaches  Check Pwned Passwords over HTTPS using a five-character hash prefix.
  --personal-info   Ask for optional personal details and compare them locally.
  --length N        Generate N characters (16–256; default: 24).
  --no-symbols      Generate using only ASCII letters and digits.
  -h, --help        Show this help.";

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Analyze {
        check_breaches: bool,
        personal_info: bool,
    },
    Generate(GenerateOptions),
    Help,
}

fn parse_args(args: impl Iterator<Item = OsString>) -> Result<Command, &'static str> {
    let mut args = args.peekable();
    if args.peek().is_some_and(|arg| arg == "generate") {
        args.next();
        return parse_generate_args(args);
    }

    let mut check_breaches = false;
    let mut personal_info = false;
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--check-breaches") if !check_breaches => check_breaches = true,
            Some("--personal-info") if !personal_info => personal_info = true,
            Some("-h" | "--help") if !check_breaches && !personal_info && args.peek().is_none() => {
                return Ok(Command::Help);
            }
            _ => return Err("Invalid arguments."),
        }
    }
    Ok(Command::Analyze {
        check_breaches,
        personal_info,
    })
}

fn parse_generate_args(args: impl Iterator<Item = OsString>) -> Result<Command, &'static str> {
    let mut args = args.peekable();
    let mut length = None;
    let mut include_symbols = true;
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("-h" | "--help")
                if length.is_none() && include_symbols && args.peek().is_none() =>
            {
                return Ok(Command::Help);
            }
            Some("--length") if length.is_none() => {
                let value = args
                    .next()
                    .and_then(|value| value.to_str()?.parse().ok())
                    .filter(|value| LENGTH_RANGE.contains(value))
                    .ok_or("--length requires an integer from 16 to 256.")?;
                length = Some(value);
            }
            Some("--no-symbols") if include_symbols => include_symbols = false,
            _ => return Err("Invalid generator options."),
        }
    }

    let mut options = GenerateOptions::default();
    if let Some(length) = length {
        options.length = length;
    }
    options.include_symbols = include_symbols;
    Ok(Command::Generate(options))
}

fn main() -> ExitCode {
    match parse_args(std::env::args_os().skip(1)) {
        Ok(Command::Analyze {
            check_breaches,
            personal_info,
        }) => analyze(check_breaches, personal_info),
        Ok(Command::Generate(options)) => match generate(options) {
            Ok(password) => {
                if writeln!(io::stdout().lock(), "{password}").is_err() {
                    eprintln!("Could not write the generated password.");
                    return ExitCode::FAILURE;
                }
                ExitCode::SUCCESS
            }
            Err(_) => {
                eprintln!("Could not obtain secure randomness from the operating system.");
                ExitCode::FAILURE
            }
        },
        Ok(Command::Help) => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("{message}\n{USAGE}");
            ExitCode::FAILURE
        }
    }
}

fn analyze(check_enabled: bool, ask_personal_info: bool) -> ExitCode {
    println!("========== PASSWORD STRENGTH CHECKER ==========");
    print!("Ingresa la contraseña: ");
    if io::stdout().flush().is_err() {
        eprintln!("Error al escribir en la terminal.");
        return ExitCode::FAILURE;
    }
    match read_password() {
        Ok(password) => {
            let analysis = if ask_personal_info {
                match read_personal_info() {
                    Ok(info) => evaluate_with_personal_info(&password, &info),
                    Err(_) => {
                        eprintln!("Could not read the optional personal details.");
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                evaluate(&password)
            };
            report(&analysis);
            report_breaches(check_breaches(&password, check_enabled));
            ExitCode::SUCCESS
        }
        Err(_) => {
            eprintln!("Error al leer la contraseña de forma oculta.");
            ExitCode::FAILURE
        }
    }
}

fn read_personal_info() -> io::Result<PersonalInfo> {
    println!("Optional personal details. Press Enter to skip any field.");
    Ok(PersonalInfo {
        name: prompt_password("Name and surnames: ")?,
        birth_date: prompt_password("Birth date (YYYY-MM-DD or DD-MM-YYYY): ")?,
        username: prompt_password("Username: ")?,
        email: prompt_password("Email address: ")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn breach_lookup_requires_explicit_opt_in() {
        assert_eq!(
            parse_args(std::iter::empty()),
            Ok(Command::Analyze {
                check_breaches: false,
                personal_info: false,
            })
        );
        assert_eq!(
            parse_args(["--check-breaches"].into_iter().map(OsString::from)),
            Ok(Command::Analyze {
                check_breaches: true,
                personal_info: false,
            })
        );
    }

    #[test]
    fn personal_information_can_be_selected_alone_or_with_breach_lookup() {
        for (flags, check_breaches) in [
            (&["--personal-info"][..], false),
            (&["--personal-info", "--check-breaches"][..], true),
        ] {
            assert_eq!(
                parse_args(flags.iter().map(OsString::from)),
                Ok(Command::Analyze {
                    check_breaches,
                    personal_info: true
                })
            );
        }
    }

    #[test]
    fn accepts_help_and_rejects_unexpected_arguments() {
        for flag in ["-h", "--help"] {
            assert_eq!(
                parse_args([flag].into_iter().map(OsString::from)),
                Ok(Command::Help)
            );
        }
        assert_eq!(
            parse_args(["--other"].into_iter().map(OsString::from)),
            Err("Invalid arguments.")
        );
        assert_eq!(
            parse_args(
                ["--check-breaches", "unexpected"]
                    .into_iter()
                    .map(OsString::from)
            ),
            Err("Invalid arguments.")
        );
    }

    #[test]
    fn generator_accepts_defaults_and_custom_options() {
        assert_eq!(
            parse_args(["generate"].into_iter().map(OsString::from)),
            Ok(Command::Generate(GenerateOptions::default()))
        );
        assert_eq!(
            parse_args(
                ["generate", "--no-symbols", "--length", "256"]
                    .into_iter()
                    .map(OsString::from)
            ),
            Ok(Command::Generate(GenerateOptions {
                length: 256,
                include_symbols: false,
            }))
        );
        assert_eq!(
            parse_args(["generate", "--help"].into_iter().map(OsString::from)),
            Ok(Command::Help)
        );
    }

    #[test]
    fn generator_rejects_invalid_lengths_and_options() {
        for args in [
            &["--length"][..],
            &["--length", "15"],
            &["--length", "257"],
            &["--length", "x"],
            &["--length", "-1"],
            &["--length", "16", "--length", "24"],
            &["--no-symbols", "--no-symbols"],
            &["--check-breaches"],
        ] {
            assert!(parse_args(
                std::iter::once("generate")
                    .chain(args.iter().copied())
                    .map(OsString::from)
            )
            .is_err());
        }
    }
}
