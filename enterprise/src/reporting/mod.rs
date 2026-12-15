mod pdf;

use std::io::{self, Write};

use crate::{AuditReport, ExportFormat};

const TITLE: &str = "Password Security Audit";

pub(crate) fn render(
    report: &AuditReport,
    format: ExportFormat,
    output: &mut impl Write,
) -> io::Result<()> {
    match format {
        ExportFormat::Json => {
            serde_json::to_writer_pretty(&mut *output, report)?;
            writeln!(output)
        }
        ExportFormat::Csv => csv(report, output),
        ExportFormat::Html => html(report, output),
        ExportFormat::Pdf => output.write_all(&pdf::render(report)),
        ExportFormat::Markdown => markdown(report, output),
    }
}

fn csv(report: &AuditReport, output: &mut impl Write) -> io::Result<()> {
    #[derive(serde::Serialize)]
    struct Row<'a> {
        schema_version: u32,
        score: usize,
        strength: &'a str,
        adjusted_entropy_bits: String,
        pattern_count: usize,
        patterns: String,
        breach_status: crate::BreachStatus,
        policy_status: crate::export::ReportPolicyStatus,
        recommendation_count: usize,
        recommendations: String,
    }

    let mut csv = csv::Writer::from_writer(output);
    csv.serialize(Row {
        schema_version: report.schema_version,
        score: report.score,
        strength: &report.strength,
        adjusted_entropy_bits: format!("{:.1}", report.adjusted_entropy_bits),
        pattern_count: report.pattern_count,
        patterns: serde_json::to_string(&report.patterns)?,
        breach_status: report.breach_status,
        policy_status: report.policy_status,
        recommendation_count: report.recommendation_count,
        recommendations: serde_json::to_string(&report.recommendations)?,
    })?;
    csv.flush()
}

fn summary(report: &AuditReport) -> [(&'static str, String); 7] {
    [
        ("Security score", format!("{}/100", report.score)),
        ("Strength", report.strength.clone()),
        (
            "Adjusted entropy",
            format!("{:.1} bits", report.adjusted_entropy_bits),
        ),
        ("Patterns detected", report.pattern_count.to_string()),
        (
            "Breach status",
            crate::export::breach_label(report.breach_status).to_owned(),
        ),
        ("Policy compliance", report.policy_status.label().to_owned()),
        ("Recommendations", report.recommendation_count.to_string()),
    ]
}

fn markdown(report: &AuditReport, output: &mut impl Write) -> io::Result<()> {
    writeln!(output, "# {TITLE}\n")?;
    for (name, value) in summary(report) {
        writeln!(output, "- **{name}** · {value}")?;
    }
    for (title, items) in [
        ("Patterns", &report.patterns),
        ("Recommendations", &report.recommendations),
    ] {
        writeln!(output, "\n## {title}\n")?;
        if items.is_empty() {
            writeln!(output, "None.")?;
        }
        for item in items {
            writeln!(output, "- {item}")?;
        }
    }
    Ok(())
}

fn html(report: &AuditReport, output: &mut impl Write) -> io::Result<()> {
    writeln!(
        output,
        r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{TITLE}</title>
<style>
  body {{ margin: 0; background: #eef2f5; color: #172934; font: 16px/1.5 system-ui, sans-serif; }}
  main {{ max-width: 46rem; margin: 2rem auto; padding: 2rem; background: #fff; }}
  h1 {{ margin: 0; border-top: 5px solid #177d79; padding-top: 1rem; }}
  dl {{ display: grid; grid-template-columns: 1fr 1fr; gap: .45rem 1rem; padding: 1rem; background: #eef5f5; }}
  dt {{ font-weight: 600; }} dd {{ margin: 0; }} ul {{ padding-left: 1.35rem; }}
  @media print {{ body {{ background: white; }} main {{ margin: 0; padding: 0; }} }}
</style>
</head><body><main><h1>{TITLE}</h1><dl>"#
    )?;
    for (name, value) in summary(report) {
        writeln!(output, "<dt>{name}</dt><dd>{}</dd>", escape_html(&value))?;
    }
    writeln!(output, "</dl>")?;
    for (title, items) in [
        ("Patterns", &report.patterns),
        ("Recommendations", &report.recommendations),
    ] {
        writeln!(output, "<h2>{title}</h2>")?;
        if items.is_empty() {
            writeln!(output, "<p>None.</p>")?;
        } else {
            writeln!(output, "<ul>")?;
            for item in items {
                writeln!(output, "<li>{}</li>", escape_html(item))?;
            }
            writeln!(output, "</ul>")?;
        }
    }
    writeln!(output, "</main></body></html>")
}

fn escape_html(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
