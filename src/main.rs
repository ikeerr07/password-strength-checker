use rpassword::read_password;
use std::ffi::OsString;
use std::io::{self, Write};
use std::process::ExitCode;

mod generator;

mod breaches;
mod complexity;
mod length;
mod password_check;
mod patterns;
mod patterns_helper;
mod report;
mod scoring;

use breaches::check_breaches;
use generator::{generate, GenerateOptions, LENGTH_RANGE};
use password_check::evaluate;
use report::{report, report_breaches};

const USAGE: &str = "Usage:
  password-strength-checker [--check-breaches]
  password-strength-checker generate [--length N] [--no-symbols]

Options:
  --check-breaches  Check Pwned Passwords over HTTPS using a five-character hash prefix.
  --length N        Generate N characters (16–256; default: 24).
  --no-symbols      Generate using only ASCII letters and digits.
  -h, --help        Show this help.";

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Analyze { check_breaches: bool },
    Generate(GenerateOptions),
    Help,
}

fn parse_args(mut args: impl Iterator<Item = OsString>) -> Result<Command, &'static str> {
    let command = match args.next() {
        None => Command::Analyze {
            check_breaches: false,
        },
        Some(arg) if arg == "--check-breaches" => Command::Analyze {
            check_breaches: true,
        },
        Some(arg) if arg == "generate" => return parse_generate_args(args),
        Some(arg) if arg == "-h" || arg == "--help" => Command::Help,
        Some(_) => return Err("Invalid arguments."),
    };
    if args.next().is_some() {
        return Err("Invalid arguments.");
    }
    Ok(command)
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
        Ok(Command::Analyze { check_breaches }) => analyze(check_breaches),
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

fn analyze(check_enabled: bool) -> ExitCode {
    println!("========== PASSWORD STRENGTH CHECKER ==========");
    print!("Ingresa la contraseña: ");
    if io::stdout().flush().is_err() {
        eprintln!("Error al escribir en la terminal.");
        return ExitCode::FAILURE;
    }
    match read_password() {
        Ok(password) => {
            let analysis = evaluate(&password);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn breach_lookup_requires_explicit_opt_in() {
        assert_eq!(
            parse_args(std::iter::empty()),
            Ok(Command::Analyze {
                check_breaches: false,
            })
        );
        assert_eq!(
            parse_args(["--check-breaches"].into_iter().map(OsString::from)),
            Ok(Command::Analyze {
                check_breaches: true,
            })
        );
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
