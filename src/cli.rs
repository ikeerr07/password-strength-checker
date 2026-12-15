//! Terminal flow shared by the command-line tools.

use std::ffi::OsString;
use std::io::{self, Write};
use std::process::ExitCode;

use rpassword::{prompt_password, read_password};
use secrecy::{ExposeSecret, SecretBox};

use crate::{
    evaluate, evaluate_with_personal_info, generate, BreachQuery, BreachStatus, GenerateOptions,
    PasswordAnalysis, PatternType, PersonalInfo, LENGTH_RANGE,
};

/// Options of an interactive analysis.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AnalyzeOptions {
    pub check_breaches: bool,
    pub personal_info: bool,
}

impl AnalyzeOptions {
    /// Applies `arg` if it is one of these options and was not given yet.
    pub fn accept(&mut self, arg: &str) -> bool {
        match arg {
            "--check-breaches" if !self.check_breaches => self.check_breaches = true,
            "--personal-info" if !self.personal_info => self.personal_info = true,
            _ => return false,
        }
        true
    }
}

/// Result of an interactive analysis. The password is no longer held.
pub struct InteractiveResult {
    pub analysis: PasswordAnalysis,
    pub breach: BreachStatus,
}

/// Reads a hidden password, prints its analysis and, when requested, checks
/// breaches. `after_report` runs between the analysis and the breach check.
pub fn analyze_interactively(
    options: AnalyzeOptions,
    after_report: impl FnOnce(&PasswordAnalysis),
) -> Result<InteractiveResult, &'static str> {
    println!("========== PASSWORD STRENGTH CHECKER ==========");
    print!("Ingresa la contraseña: ");
    io::stdout()
        .flush()
        .map_err(|_| "Error al escribir en la terminal.")?;
    let password = SecretBox::new(Box::new(
        read_password().map_err(|_| "Error al leer la contraseña de forma oculta.")?,
    ));
    let analysis = if options.personal_info {
        let info =
            read_personal_info().map_err(|_| "Could not read the optional personal details.")?;
        evaluate_with_personal_info(password.expose_secret(), &info)
    } else {
        evaluate(password.expose_secret())
    };
    let query = options
        .check_breaches
        .then(|| BreachQuery::new(password.expose_secret()));
    drop(password);

    report(&analysis);
    after_report(&analysis);
    let breach = query.map_or(BreachStatus::Skipped, BreachQuery::lookup);
    report_breaches(breach);
    Ok(InteractiveResult { analysis, breach })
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

/// Parses the arguments after `generate`. `None` means that help was requested.
pub fn parse_generate_args(
    args: impl Iterator<Item = OsString>,
) -> Result<Option<GenerateOptions>, &'static str> {
    let mut args = args.peekable();
    let mut length = None;
    let mut include_symbols = true;
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("-h" | "--help")
                if length.is_none() && include_symbols && args.peek().is_none() =>
            {
                return Ok(None);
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
    Ok(Some(options))
}

/// Generates a password and writes it to standard output.
pub fn print_generated(options: GenerateOptions) -> ExitCode {
    match generate(options) {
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
    }
}

/// Writes the licences of the edition, followed by NOTICE and the
/// third-party notices, to standard output.
pub fn print_notices(licences: &[&str]) -> ExitCode {
    let mut output = io::stdout().lock();
    let texts = licences.iter().chain([
        &crate::notices::NOTICE,
        &crate::notices::THIRD_PARTY_NOTICES,
    ]);
    for text in texts {
        // A closed pipe, as when quitting a pager early, is not an error.
        if writeln!(output, "{}\n", text.trim_end()).is_err() {
            return ExitCode::SUCCESS;
        }
    }
    ExitCode::SUCCESS
}

/// Writes the privacy policy to standard output.
pub fn print_privacy() -> ExitCode {
    // A closed pipe, as when quitting a pager early, is not an error.
    let _ = writeln!(
        io::stdout().lock(),
        "{}",
        crate::notices::PRIVACY.trim_end()
    );
    ExitCode::SUCCESS
}

/// Prints the analysis sections.
pub fn report(analysis: &PasswordAnalysis) {
    let PasswordAnalysis {
        length,
        complexity,
        patterns,
        entropy,
        security,
        personal_info,
    } = analysis;
    println!("\n========== LENGTH ANALYSIS ==========\n");
    println!("Password length: {} characters", length.count);
    println!("Length status: {:?}", length.status);

    println!("\n========== COMPLEXITY ANALYSIS ==========\n");
    println!("Uppercase: {}", complexity.flags.uppercase);
    println!("Lowercase: {}", complexity.flags.lowercase);
    println!("Numbers: {}", complexity.flags.numbers);
    println!("Special characters: {}", complexity.flags.special_char);
    println!("\nComplexity score: {}/4", complexity.score);
    println!("Complexity status: {:?}", complexity.status);

    println!("\n========== PATTERNS ANALYSIS ==========\n");
    for rule in PatternType::RULES {
        let result = if patterns
            .patterns_detected
            .iter()
            .any(|detected| detected.kind == rule.kind)
        {
            "DETECTED"
        } else {
            "NOT DETECTED"
        };
        println!("{:<27} {}", rule.label, result);
    }
    println!(
        "\nPattern types detected: {} / {}",
        patterns.patterns_detected.len(),
        PatternType::RULES.len()
    );
    println!(
        "Characters covered by predictable patterns: {} / {}",
        patterns.covered_chars, length.count
    );

    println!("\n========== ENTROPY ANALYSIS ==========\n");
    println!("{entropy}");
    println!("Model estimate. Actual entropy depends on how the password was chosen.");

    println!("\n========== PERSONAL INFORMATION ==========\n");
    println!("{personal_info}");

    println!("\n========== SECURITY SCORE ==========\n");
    let filled = security.score.min(100) / 5;
    println!(
        "[{}{}] {}/100",
        "#".repeat(filled),
        "-".repeat(20 - filled),
        security.score
    );
    println!("Estimated strength: {}", security.status);
    println!("\nRecommendations:");
    for recommendation in &security.recommendations {
        println!("- {}", recommendation);
    }
    println!("\nRelative estimate based on length, character variety, and detected patterns.");
}

fn report_breaches(status: BreachStatus) {
    println!("\n========== BREACH CHECK ==========\n");
    let message = match status {
        BreachStatus::Skipped => "Not checked. Use --check-breaches to query Pwned Passwords.",
        BreachStatus::Found => {
            "WARNING: Password found in known breaches. Change it wherever you use it."
        }
        BreachStatus::NoMatch => "No match in the Pwned Passwords dataset.",
        BreachStatus::Unavailable => "Breach check unavailable.",
    };
    println!("{message}\n");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Option<GenerateOptions>, &'static str> {
        parse_generate_args(args.iter().map(OsString::from))
    }

    #[test]
    fn analyze_options_accept_each_flag_once() {
        let mut options = AnalyzeOptions::default();
        assert!(options.accept("--personal-info"));
        assert!(options.accept("--check-breaches"));
        assert!(!options.accept("--personal-info"));
        assert!(!options.accept("--policy"));
        assert_eq!(
            options,
            AnalyzeOptions {
                check_breaches: true,
                personal_info: true,
            }
        );
    }

    #[test]
    fn generator_accepts_defaults_and_custom_options() {
        assert_eq!(parse(&[]), Ok(Some(GenerateOptions::default())));
        assert_eq!(
            parse(&["--no-symbols", "--length", "256"]),
            Ok(Some(GenerateOptions {
                length: 256,
                include_symbols: false,
            }))
        );
        assert_eq!(parse(&["--help"]), Ok(None));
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
            &["--help", "--no-symbols"],
        ] {
            assert!(parse(args).is_err(), "{args:?}");
        }
    }
}
