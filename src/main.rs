use rpassword::read_password;
use std::ffi::OsString;
use std::io::{self, Write};
use std::process::ExitCode;

mod breaches;
mod complexity;
mod length;
mod password_check;
mod patterns;
mod patterns_helper;
mod report;
mod scoring;

use breaches::check_breaches;
use password_check::evaluate;
use report::{report, report_breaches};

const USAGE: &str = "Usage: password-strength-checker [--check-breaches]

Options:
  --check-breaches  Check Pwned Passwords over HTTPS using a five-character hash prefix.
  -h, --help        Show this help.";

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Analyze { check_breaches: bool },
    Help,
}

fn parse_args(mut args: impl Iterator<Item = OsString>) -> Option<Command> {
    let command = match args.next() {
        None => Command::Analyze {
            check_breaches: false,
        },
        Some(arg) if arg == "--check-breaches" => Command::Analyze {
            check_breaches: true,
        },
        Some(arg) if arg == "-h" || arg == "--help" => Command::Help,
        Some(_) => return None,
    };
    args.next().is_none().then_some(command)
}

fn main() -> ExitCode {
    let check_enabled = match parse_args(std::env::args_os().skip(1)) {
        Some(Command::Analyze { check_breaches }) => check_breaches,
        Some(Command::Help) => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        None => {
            eprintln!("Invalid arguments.\n{USAGE}");
            return ExitCode::FAILURE;
        }
    };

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
            Some(Command::Analyze {
                check_breaches: false,
            })
        );
        assert_eq!(
            parse_args(["--check-breaches"].into_iter().map(OsString::from)),
            Some(Command::Analyze {
                check_breaches: true,
            })
        );
    }

    #[test]
    fn accepts_help_and_rejects_unexpected_arguments() {
        for flag in ["-h", "--help"] {
            assert_eq!(
                parse_args([flag].into_iter().map(OsString::from)),
                Some(Command::Help)
            );
        }
        assert_eq!(
            parse_args(["--other"].into_iter().map(OsString::from)),
            None
        );
        assert_eq!(
            parse_args(
                ["--check-breaches", "unexpected"]
                    .into_iter()
                    .map(OsString::from)
            ),
            None
        );
    }
}
