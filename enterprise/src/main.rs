use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;

mod audit;

use password_strength_checker::cli::{
    analyze_interactively, parse_generate_args, print_generated, print_notices, print_privacy,
    AnalyzeOptions,
};
use password_strength_checker::{notices, GenerateOptions};
use password_strength_enterprise::{AuditReport, ExportFormat, PasswordPolicy};

const USAGE: &str = "Usage:
  password-strength-enterprise [--check-breaches] [--personal-info] [--policy PATH]
    [--export FORMAT --output PATH]
  password-strength-enterprise audit --policy PATH [--check-breaches] [--format FORMAT] [--output PATH]
  password-strength-enterprise generate [--length N] [--no-symbols]

Options:
  --check-breaches  Check Pwned Passwords over HTTPS using a five-character hash prefix.
  --personal-info   Ask for optional personal details and compare them locally.
  --policy PATH     Evaluate the local TOML password policy at PATH.
  --export FORMAT   Save an interactive analysis to a new file.
  --format FORMAT   Audit format (json by default). Formats: json, csv, html, pdf, markdown.
  --output PATH     Save to a new file. Audit writes to stdout when omitted.
  --length N        Generate N characters (16–256; default: 24).
  --no-symbols      Generate using only ASCII letters and digits.
  --licenses        Show the licences and third-party notices.
  --privacy         Show what the application sends and to whom.
  -V, --version     Show the version.
  -h, --help        Show this help.";

#[derive(Debug, Default, PartialEq, Eq)]
struct EnterpriseOptions {
    analyze: AnalyzeOptions,
    policy_path: Option<PathBuf>,
    export_format: Option<ExportFormat>,
    output_path: Option<PathBuf>,
}

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Analyze(EnterpriseOptions),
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

    let mut options = EnterpriseOptions::default();
    while let Some(arg) = args.next() {
        match arg.to_str() {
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
                if options == EnterpriseOptions::default() && args.peek().is_none() =>
            {
                return Ok(Command::Help);
            }
            Some("--licenses")
                if options == EnterpriseOptions::default() && args.peek().is_none() =>
            {
                return Ok(Command::Licenses);
            }
            Some("--privacy")
                if options == EnterpriseOptions::default() && args.peek().is_none() =>
            {
                return Ok(Command::Privacy);
            }
            Some("-V" | "--version")
                if options == EnterpriseOptions::default() && args.peek().is_none() =>
            {
                return Ok(Command::Version);
            }
            Some(arg) if options.analyze.accept(arg) => {}
            _ => return Err("Invalid arguments."),
        }
    }
    if options.export_format.is_some() != options.output_path.is_some() {
        return Err("Interactive export requires both --export FORMAT and --output PATH.");
    }
    Ok(Command::Analyze(options))
}

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1).peekable();
    if args.peek().is_some_and(|arg| arg == "audit") {
        args.next();
        return audit::launch(args);
    }
    match parse_args(args) {
        Ok(Command::Analyze(options)) => analyze(options),
        Ok(Command::Generate(options)) => print_generated(options),
        Ok(Command::Privacy) => print_privacy(),
        Ok(Command::Version) => {
            println!("password-strength-enterprise {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Ok(Command::Licenses) => {
            print_notices(&[password_strength_enterprise::LICENSE, notices::LICENSE])
        }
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

fn analyze(options: EnterpriseOptions) -> ExitCode {
    let policy = match options.policy_path.as_deref().map(PasswordPolicy::load) {
        Some(Err(error)) => {
            eprintln!("{error}");
            return ExitCode::FAILURE;
        }
        policy => policy.and_then(Result::ok),
    };

    let mut policy_result = None;
    let result = analyze_interactively(options.analyze, |analysis| {
        if let Some(policy) = &policy {
            let result = policy.evaluate(analysis);
            println!("\n========== SECURITY POLICY ==========\n");
            println!("{result}");
            policy_result = Some(result);
        }
    });
    let result = match result {
        Ok(result) => result,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::FAILURE;
        }
    };

    if let (Some(format), Some(path)) = (options.export_format, options.output_path) {
        let report = AuditReport::new(&result.analysis, result.breach, policy_result.as_ref());
        if let Err(error) = report.save(format, &path) {
            eprintln!("Could not write the audit report: {error}");
            return ExitCode::FAILURE;
        }
        println!("Audit report saved.");
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Command, &'static str> {
        parse_args(args.iter().map(OsString::from))
    }

    #[test]
    fn policy_paths_are_explicit_and_can_be_combined_with_other_options() {
        assert_eq!(
            parse(&["--policy", "example policy.toml", "--personal-info"]),
            Ok(Command::Analyze(EnterpriseOptions {
                analyze: AnalyzeOptions {
                    personal_info: true,
                    check_breaches: false,
                },
                policy_path: Some("example policy.toml".into()),
                ..Default::default()
            }))
        );
        assert!(parse(&["--policy", "--personal-info"]).is_err());
    }

    #[test]
    fn export_requires_both_format_and_output() {
        assert_eq!(
            parse(&[
                "--export",
                "pdf",
                "--output",
                "audit.pdf",
                "--check-breaches"
            ]),
            Ok(Command::Analyze(EnterpriseOptions {
                analyze: AnalyzeOptions {
                    check_breaches: true,
                    personal_info: false,
                },
                export_format: Some(ExportFormat::Pdf),
                output_path: Some("audit.pdf".into()),
                ..Default::default()
            }))
        );
        assert!(parse(&["--export", "pdf"]).is_err());
        assert!(parse(&["--output", "audit.pdf"]).is_err());
        assert!(parse(&["--export", "docx", "--output", "audit.docx"]).is_err());
    }

    #[test]
    fn accepts_help_generator_and_rejects_unexpected_arguments() {
        assert_eq!(parse(&["--help"]), Ok(Command::Help));
        assert_eq!(parse(&["generate", "--help"]), Ok(Command::Help));
        assert_eq!(
            parse(&["generate", "--no-symbols"]),
            Ok(Command::Generate(GenerateOptions {
                include_symbols: false,
                ..Default::default()
            }))
        );
        for args in [
            &["--other"][..],
            &["--policy", "a.toml", "--policy", "b.toml"],
        ] {
            assert_eq!(parse(args), Err("Invalid arguments."), "{args:?}");
        }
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
