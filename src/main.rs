use rpassword::{prompt_password, read_password};
use secrecy::{ExposeSecret, SecretBox};
use std::ffi::OsString;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

mod audit;
mod report;

use password_strength_checker::{
    evaluate, evaluate_with_personal_info, generate, AuditReport, BreachQuery, BreachStatus,
    ExportFormat, GenerateOptions, PersonalInfo, LENGTH_RANGE,
};
use report::{report, report_breaches};

const USAGE: &str = "Usage:
  password-strength-checker [--check-breaches] [--personal-info] [--policy PATH]
    [--export FORMAT --output PATH]
  password-strength-checker audit --policy PATH [--check-breaches] [--format FORMAT] [--output PATH]
  password-strength-checker generate [--length N] [--no-symbols]

Options:
  --check-breaches  Check Pwned Passwords over HTTPS using a five-character hash prefix.
  --personal-info   Ask for optional personal details and compare them locally.
  --policy PATH     Evaluate the local TOML password policy at PATH.
  --export FORMAT   Save an interactive analysis to a new file.
  --format FORMAT   Audit format (json by default). Formats: json, csv, html, pdf, markdown.
  --output PATH     Save to a new file. Audit writes to stdout when omitted.
  --length N        Generate N characters (16–256; default: 24).
  --no-symbols      Generate using only ASCII letters and digits.
  -h, --help        Show this help.";

#[derive(Debug, Default, PartialEq, Eq)]
struct AnalyzeOptions {
    check_breaches: bool,
    personal_info: bool,
    policy_path: Option<PathBuf>,
    export_format: Option<ExportFormat>,
    output_path: Option<PathBuf>,
}

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Analyze(AnalyzeOptions),
    Generate(GenerateOptions),
    Help,
}

fn parse_args(args: impl Iterator<Item = OsString>) -> Result<Command, &'static str> {
    let mut args = args.peekable();
    if args.peek().is_some_and(|arg| arg == "generate") {
        args.next();
        return parse_generate_args(args);
    }

    let mut options = AnalyzeOptions::default();
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--check-breaches") if !options.check_breaches => options.check_breaches = true,
            Some("--personal-info") if !options.personal_info => options.personal_info = true,
            Some("--policy") if options.policy_path.is_none() => {
                options.policy_path = Some(audit::path_argument(
                    args.next(),
                    "--policy requires a file path.",
                )?);
            }
            Some("--export") if options.export_format.is_none() => {
                options.export_format = Some(audit::format_argument(args.next())?);
            }
            Some("--output") if options.output_path.is_none() => {
                options.output_path = Some(audit::path_argument(
                    args.next(),
                    "--output requires a new file path.",
                )?);
            }
            Some("-h" | "--help")
                if options == AnalyzeOptions::default() && args.peek().is_none() =>
            {
                return Ok(Command::Help);
            }
            _ => return Err("Invalid arguments."),
        }
    }
    if options.export_format.is_some() != options.output_path.is_some() {
        return Err("Interactive export requires both --export FORMAT and --output PATH.");
    }
    Ok(Command::Analyze(options))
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
    let mut args = std::env::args_os().skip(1).peekable();
    if args.peek().is_some_and(|arg| arg == "audit") {
        args.next();
        return audit::launch(args);
    }
    match parse_args(args) {
        Ok(Command::Analyze(options)) => analyze(options),
        Ok(Command::Generate(options)) => match generate(options) {
            Ok(password) => {
                if writeln!(io::stdout().lock(), "{}", password.expose_secret()).is_err() {
                    eprintln!("Could not write the generated password.");
                    return ExitCode::FAILURE;
                }
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("{error}");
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

fn analyze(options: AnalyzeOptions) -> ExitCode {
    let policy = match options
        .policy_path
        .as_deref()
        .map(audit::load_policy)
        .transpose()
    {
        Ok(policy) => policy,
        Err(error) => {
            eprintln!("{error}");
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
            let password = SecretBox::new(Box::new(password));
            let analysis = if options.personal_info {
                match read_personal_info() {
                    Ok(info) => evaluate_with_personal_info(password.expose_secret(), &info),
                    Err(_) => {
                        eprintln!("Could not read the optional personal details.");
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                evaluate(password.expose_secret())
            };
            let query = options
                .check_breaches
                .then(|| BreachQuery::new(password.expose_secret()));
            drop(password);

            report(&analysis);
            let policy_result = policy.as_ref().map(|policy| policy.evaluate(&analysis));
            if let Some(policy_result) = &policy_result {
                println!("\n========== SECURITY POLICY ==========\n");
                println!("{policy_result}");
            }
            let breach = query.map_or(BreachStatus::Skipped, BreachQuery::lookup);
            report_breaches(breach);
            if let (Some(format), Some(path)) = (options.export_format, options.output_path) {
                let report = AuditReport::new(&analysis, breach, policy_result.as_ref());
                if let Err(error) = report.save(format, &path) {
                    eprintln!("Could not write the audit report: {error}");
                    return ExitCode::FAILURE;
                }
                println!("Audit report saved.");
            }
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
        name: Box::new(prompt_password("Name and surnames: ")?).into(),
        birth_date: Box::new(prompt_password("Birth date (YYYY-MM-DD or DD-MM-YYYY): ")?).into(),
        username: Box::new(prompt_password("Username: ")?).into(),
        email: Box::new(prompt_password("Email address: ")?).into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn breach_lookup_requires_explicit_opt_in() {
        assert_eq!(
            parse_args(std::iter::empty()),
            Ok(Command::Analyze(AnalyzeOptions::default()))
        );
        assert_eq!(
            parse_args(["--check-breaches"].into_iter().map(OsString::from)),
            Ok(Command::Analyze(AnalyzeOptions {
                check_breaches: true,
                ..Default::default()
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
                parse_args(flags.iter().map(OsString::from)),
                Ok(Command::Analyze(AnalyzeOptions {
                    check_breaches,
                    personal_info: true,
                    ..Default::default()
                }))
            );
        }
    }

    #[test]
    fn policy_paths_are_explicit_and_can_be_combined_with_other_options() {
        assert_eq!(
            parse_args(
                ["--policy", "example policy.toml", "--personal-info"]
                    .into_iter()
                    .map(OsString::from)
            ),
            Ok(Command::Analyze(AnalyzeOptions {
                policy_path: Some("example policy.toml".into()),
                personal_info: true,
                ..Default::default()
            }))
        );
        assert!(parse_args(
            ["--policy", "--personal-info"]
                .into_iter()
                .map(OsString::from)
        )
        .is_err());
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
