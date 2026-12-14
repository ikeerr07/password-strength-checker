use std::{
    ffi::OsString,
    fs,
    io::{self, IsTerminal, Read, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};

use zeroize::{Zeroize, Zeroizing};

use password_strength_checker::{
    evaluate, AuditReport, BreachQuery, BreachStatus, ExportFormat, PasswordPolicy, PolicyFinding,
    PolicyResult, PolicyStatus,
};

#[derive(Debug, PartialEq, Eq)]
struct AuditOptions {
    policy: PathBuf,
    format: ExportFormat,
    output: Option<PathBuf>,
    check_breaches: bool,
}

#[derive(Debug, PartialEq, Eq)]
enum AuditDecision {
    Passed,
    Failed,
    Compromised,
    Unavailable { policy: bool, breach: bool },
}

impl AuditDecision {
    fn exit_code(&self) -> u8 {
        match self {
            Self::Passed => 0,
            Self::Failed => 1,
            Self::Compromised => 2,
            Self::Unavailable { .. } => 3,
        }
    }

    fn from_results(policy: &PolicyResult, breach: BreachStatus) -> Self {
        let incomplete = policy.status == PolicyStatus::Incomplete
            || policy
                .findings
                .contains(&PolicyFinding::PersonalInformationUnchecked);
        let unavailable = breach == BreachStatus::Unavailable;
        if incomplete || unavailable {
            Self::Unavailable {
                policy: incomplete,
                breach: unavailable,
            }
        } else if breach == BreachStatus::Found {
            Self::Compromised
        } else if policy.status == PolicyStatus::Failed {
            Self::Failed
        } else {
            Self::Passed
        }
    }
}

pub(crate) fn launch(args: impl Iterator<Item = OsString>) -> ExitCode {
    let mut args = args.peekable();
    if args
        .peek()
        .is_some_and(|arg| arg == "--help" || arg == "-h")
    {
        args.next();
        if args.peek().is_none() {
            println!("{}", crate::USAGE);
            return ExitCode::SUCCESS;
        }
        eprintln!("Use audit --help without other arguments.");
        return ExitCode::from(3);
    }

    let result = launch_with_options(args);
    match result {
        Ok(decision) => {
            if let AuditDecision::Unavailable { policy, breach } = decision {
                if policy {
                    eprintln!("The security policy requires an evaluation that was not performed.");
                }
                if breach {
                    eprintln!("The requested breach lookup was unavailable.");
                }
            }
            ExitCode::from(decision.exit_code())
        }
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(3)
        }
    }
}

fn launch_with_options(args: impl Iterator<Item = OsString>) -> Result<AuditDecision, String> {
    let options = parse_args(args)?;
    let input = io::stdin();
    if input.is_terminal() {
        return Err(
            "Audit requires one password on standard input from a pipe or redirected input."
                .to_owned(),
        );
    }
    run(
        &options,
        input.lock(),
        io::stdout().lock(),
        BreachQuery::lookup,
    )
}

fn parse_args(mut args: impl Iterator<Item = OsString>) -> Result<AuditOptions, &'static str> {
    let mut policy = None;
    let mut format = None;
    let mut output = None;
    let mut check_breaches = false;
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--policy") if policy.is_none() => {
                policy = Some(path_argument(
                    args.next(),
                    "--policy requires a file path.",
                )?);
            }
            Some("--format") if format.is_none() => {
                format = Some(format_argument(args.next())?);
            }
            Some("--output") if output.is_none() => {
                output = Some(path_argument(
                    args.next(),
                    "--output requires a new file path.",
                )?);
            }
            Some("--check-breaches") if !check_breaches => check_breaches = true,
            _ => return Err("Invalid audit arguments. See audit --help."),
        }
    }
    Ok(AuditOptions {
        policy: policy.ok_or("Audit requires --policy PATH.")?,
        format: format.unwrap_or_default(),
        output,
        check_breaches,
    })
}

pub(crate) fn path_argument(
    value: Option<OsString>,
    error: &'static str,
) -> Result<PathBuf, &'static str> {
    value
        .filter(|value| !value.is_empty() && !value.to_string_lossy().starts_with('-'))
        .map(PathBuf::from)
        .ok_or(error)
}

pub(crate) fn format_argument(value: Option<OsString>) -> Result<ExportFormat, &'static str> {
    value
        .as_deref()
        .and_then(|value| value.to_str())
        .ok_or("Expected format: json, csv, html, pdf or markdown.")?
        .parse()
}

pub(crate) fn load_policy(path: &Path) -> Result<PasswordPolicy, String> {
    let config = fs::read_to_string(path)
        .map_err(|error| format!("Could not read the password policy: {error}"))?;
    config
        .parse::<PasswordPolicy>()
        .map_err(|error| format!("Invalid password policy: {}", error.message()))
}

fn run(
    options: &AuditOptions,
    input: impl Read,
    output: impl Write,
    lookup: impl FnOnce(BreachQuery) -> BreachStatus,
) -> Result<AuditDecision, String> {
    let policy = load_policy(&options.policy)?;
    let input = read_secret_input(input)?;
    let source = std::str::from_utf8(&input)
        .map_err(|_| "Could not read a UTF-8 password from standard input.")?;
    if source.is_empty() {
        return Err("No password was supplied on standard input.".to_owned());
    }
    let password = source
        .strip_suffix("\r\n")
        .or_else(|| source.strip_suffix('\n'))
        .unwrap_or(source);
    if password.contains(['\n', '\r']) {
        return Err("Expected one password on one line.".to_owned());
    }

    let analysis = evaluate(password);
    let query = options.check_breaches.then(|| BreachQuery::new(password));
    drop(input);

    let result = policy.evaluate(&analysis);
    let breach = query.map_or(BreachStatus::Skipped, lookup);
    let report = AuditReport::new(&analysis, breach, Some(&result));
    if let Some(path) = &options.output {
        report.save(options.format, path)
    } else {
        report.write_to(options.format, output)
    }
    .map_err(|error| format!("Could not write the audit report: {error}"))?;

    Ok(AuditDecision::from_results(&result, breach))
}

fn read_secret_input(mut input: impl Read) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let mut input_bytes = Zeroizing::new(Vec::new());
    let mut chunk = Zeroizing::new([0; 4096]);
    loop {
        let length = match input.read(chunk.as_mut()) {
            Ok(0) => return Ok(input_bytes),
            Ok(length) => length,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err("Could not read the password from standard input."),
        };
        let required = input_bytes.len() + length;
        if required > input_bytes.capacity() {
            // Moving to a new protected allocation wipes the old one before it is freed.
            let capacity = required.max(input_bytes.capacity().saturating_mul(2));
            let mut larger = Zeroizing::new(Vec::with_capacity(capacity));
            larger.extend_from_slice(&input_bytes);
            input_bytes = larger;
        }
        input_bytes.extend_from_slice(&chunk[..length]);
        chunk[..length].zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWORD: &str = "FicticioSecreto7!1234";
    const SHA1_SUFFIX: &str = "0E33103CEE1B581EC3A38092163A4D2194E";
    const SHA1_PREFIX: &str = "34536";

    #[test]
    fn returns_four_exit_codes_with_simulated_breach_responses() {
        let folder = tempfile::tempdir().unwrap();
        let policy = folder.path().join("policy.toml");
        // The breach client exercises simulated HTTP responses separately.
        for (rules, enabled, lookup_status, expected) in [
            ("min_length = 1", false, None, 0),
            ("min_length = 1", true, Some(BreachStatus::NoMatch), 0),
            ("min_length = 60", false, None, 1),
            ("min_length = 60", true, Some(BreachStatus::Found), 2),
            ("min_length = 60", true, None, 3),
            (
                "min_length = 60\nallow_personal_information = false",
                true,
                Some(BreachStatus::Found),
                3,
            ),
            ("allow_personal_information = false", false, None, 3),
        ] {
            fs::write(&policy, format!("[password_policy]\n{rules}")).unwrap();
            let input = format!("{PASSWORD}\r\n");
            let mut output = Vec::new();
            let decision = run(
                &AuditOptions {
                    policy: policy.clone(),
                    format: ExportFormat::Json,
                    output: None,
                    check_breaches: enabled,
                },
                input.as_bytes(),
                &mut output,
                |_| {
                    assert!(enabled);
                    lookup_status.unwrap_or(BreachStatus::Unavailable)
                },
            )
            .unwrap();
            assert_eq!(decision.exit_code(), expected);
            let exported = String::from_utf8(output).unwrap();
            assert!(!exported.contains(PASSWORD));
            assert!(!exported.contains(SHA1_PREFIX));
            assert!(!exported.contains(SHA1_SUFFIX));
            assert!(serde_json::from_str::<serde_json::Value>(&exported).is_ok());
        }
    }

    #[test]
    fn preserves_unicode_when_input_spans_several_read_buffers() {
        let input = format!("{}密碼  \r\n", "x".repeat(4095));
        let bytes = read_secret_input(input.as_bytes()).unwrap();
        assert_eq!(bytes.as_slice(), input.as_bytes());
    }

    #[test]
    fn validates_input_and_output_without_using_the_network() {
        let folder = tempfile::tempdir().unwrap();
        let policy = folder.path().join("policy.toml");
        fs::write(&policy, "[password_policy]").unwrap();
        let path = folder.path().join("report.json");
        let options = AuditOptions {
            policy,
            format: ExportFormat::Json,
            output: Some(path.clone()),
            check_breaches: false,
        };

        for input in [&b""[..], &b"first\nsecond\n"[..], &b"\xFF\n"[..]] {
            let error =
                run(&options, input, io::sink(), |_| panic!("unexpected lookup")).unwrap_err();
            assert!(!path.exists(), "{error}");
        }

        let mut output = Vec::new();
        run(&options, &b" zR7!Xk8$ v \n"[..], &mut output, |_| {
            panic!("unexpected lookup")
        })
        .unwrap();
        assert!(output.is_empty());
        assert!(path.exists());
        assert!(run(&options, &b"another"[..], io::sink(), |_| panic!(
            "unexpected lookup"
        ))
        .is_err());
    }
}
