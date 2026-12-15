use std::ffi::OsString;
use std::process::ExitCode;

use password_strength_checker::cli::{
    analyze_interactively, parse_generate_args, print_generated, print_notices, print_privacy,
    AnalyzeOptions,
};
use password_strength_checker::{notices, GenerateOptions};

const USAGE: &str = "Usage:
  password-strength-checker [--check-breaches] [--personal-info]
  password-strength-checker generate [--length N] [--no-symbols]

Options:
  --check-breaches  Check Pwned Passwords over HTTPS using a five-character hash prefix.
  --personal-info   Ask for optional personal details and compare them locally.
  --length N        Generate N characters (16–256; default: 24).
  --no-symbols      Generate using only ASCII letters and digits.
  --licenses        Show the licences and third-party notices.
  --privacy         Show what the application sends and to whom.
  -V, --version     Show the version.
  -h, --help        Show this help.

Security policies, CI/CD audits and report exports are part of the
enterprise edition: password-strength-enterprise.";

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Analyze(AnalyzeOptions),
    Generate(GenerateOptions),
    Help,
    Licenses,
    Privacy,
    Version,
}

fn parse_args(args: impl Iterator<Item = OsString>) -> Result<Command, &'static str> {
    let mut args = args.peekable();
    if args.peek().is_some_and(|arg| arg == "generate") {
        args.next();
        return Ok(parse_generate_args(args)?.map_or(Command::Help, Command::Generate));
    }

    let mut options = AnalyzeOptions::default();
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("-h" | "--help")
                if options == AnalyzeOptions::default() && args.peek().is_none() =>
            {
                return Ok(Command::Help);
            }
            Some("--licenses") if options == AnalyzeOptions::default() && args.peek().is_none() => {
                return Ok(Command::Licenses);
            }
            Some("--privacy") if options == AnalyzeOptions::default() && args.peek().is_none() => {
                return Ok(Command::Privacy);
            }
            Some("-V" | "--version")
                if options == AnalyzeOptions::default() && args.peek().is_none() =>
            {
                return Ok(Command::Version);
            }
            Some(arg) if options.accept(arg) => {}
            _ => return Err("Invalid arguments."),
        }
    }
    Ok(Command::Analyze(options))
}

fn main() -> ExitCode {
    match parse_args(std::env::args_os().skip(1)) {
        Ok(Command::Analyze(options)) => match analyze_interactively(options, |_| {}) {
            Ok(_) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{error}");
                ExitCode::FAILURE
            }
        },
        Ok(Command::Generate(options)) => print_generated(options),
        Ok(Command::Privacy) => print_privacy(),
        Ok(Command::Version) => {
            println!("password-strength-checker {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Ok(Command::Licenses) => print_notices(&[notices::LICENSE]),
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

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Command, &'static str> {
        parse_args(args.iter().map(OsString::from))
    }

    #[test]
    fn breach_lookup_requires_explicit_opt_in() {
        assert_eq!(parse(&[]), Ok(Command::Analyze(AnalyzeOptions::default())));
        assert_eq!(
            parse(&["--check-breaches"]),
            Ok(Command::Analyze(AnalyzeOptions {
                check_breaches: true,
                personal_info: false,
            }))
        );
    }

    #[test]
    fn personal_information_can_be_selected_alone_or_with_breach_lookup() {
        for (flags, check_breaches) in [
            (&["--personal-info"][..], false),
            (&["--personal-info", "--check-breaches"][..], true),
        ] {
            assert_eq!(
                parse(flags),
                Ok(Command::Analyze(AnalyzeOptions {
                    check_breaches,
                    personal_info: true,
                }))
            );
        }
    }

    #[test]
    fn accepts_help_and_rejects_unexpected_arguments() {
        for flag in ["-h", "--help"] {
            assert_eq!(parse(&[flag]), Ok(Command::Help));
        }
        for args in [
            &["--other"][..],
            &["--check-breaches", "unexpected"],
            &["--policy", "policy.toml"],
            &["--export", "json", "--output", "audit.json"],
            &["audit", "--policy", "policy.toml"],
        ] {
            assert_eq!(parse(args), Err("Invalid arguments."), "{args:?}");
        }
    }

    #[test]
    fn generator_arguments_are_parsed_after_the_subcommand() {
        assert_eq!(
            parse(&["generate", "--length", "32"]),
            Ok(Command::Generate(GenerateOptions {
                length: 32,
                include_symbols: true,
            }))
        );
        assert_eq!(parse(&["generate", "--help"]), Ok(Command::Help));
        assert!(parse(&["generate", "--check-breaches"]).is_err());
    }

    #[test]
    fn licences_are_shown_only_without_other_arguments() {
        assert_eq!(parse(&["--licenses"]), Ok(Command::Licenses));
        assert_eq!(parse(&["--privacy"]), Ok(Command::Privacy));
        assert_eq!(parse(&["--version"]), Ok(Command::Version));
        assert_eq!(parse(&["-V"]), Ok(Command::Version));
        assert!(parse(&["--version", "--check-breaches"]).is_err());
        assert!(parse(&["--privacy", "--licenses"]).is_err());
        assert!(parse(&["--licenses", "--check-breaches"]).is_err());
        assert!(parse(&["--check-breaches", "--licenses"]).is_err());
    }
}
