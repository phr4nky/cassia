//! Reports as text, JSON and SARIF.

use std::fmt::Write as _;

use serde_json::{Value, json};

use crate::report::{Report, Severity};
use crate::rule::Mode;

/// Places shown per rule in a readable report; the other formats have all.
const PLACES: usize = 20;

/// A readable report.
pub fn text(report: &Report, color: bool) -> String {
    let paint = |code: &str, s: &str| match color {
        true => format!("\x1b[{code}m{s}\x1b[0m"),
        false => s.to_string(),
    };
    let mut out = String::new();
    let (mut last, mut shown) = ("", 0);
    for f in &report.findings {
        if f.rule != last {
            (last, shown) = (&f.rule, 0);
            let label = match f.severity {
                Severity::Error => paint("1;31", "error"),
                Severity::Warning => paint("1;33", "warning"),
                Severity::Info => paint("1;36", "info"),
            };
            let _ = write!(out, "\n{label} {}", paint("1", &f.rule));
            if let Some(rule) = report.rule(&f.rule) {
                let _ = write!(out, "\n  {}", clean(&rule.summary));
                if !rule.source.is_empty() {
                    let _ = write!(out, " ({})", clean(&rule.source));
                }
            }
            out.push('\n');
        }
        shown += 1;
        if shown > PLACES {
            if shown == PLACES + 1 {
                let all = report.findings.iter().filter(|o| o.rule == f.rule).count();
                let _ = writeln!(out, "    … and {} more", all - PLACES);
            }
            continue;
        }
        let _ = write!(out, "    {}: {}", clean(&f.place), clean(&f.message));
        if f.count > 1 {
            let _ = write!(out, " {}", paint("2", &format!("×{}", f.count)));
        }
        if report.mode == Mode::Analyze && !f.positions.is_empty() {
            let at: Vec<String> = f.positions.iter().map(|p| format!("#{p}")).collect();
            let _ = write!(out, " {}", paint("2", &format!("[{}]", at.join(", "))));
        }
        out.push('\n');
    }
    for note in &report.notes {
        let _ = write!(out, "\n{}: {}", paint("36", "note"), clean(note));
    }
    for problem in &report.problems {
        let _ = write!(out, "\n{}: {}", paint("1;31", "problem"), clean(problem));
    }
    if !report.notes.is_empty() || !report.problems.is_empty() {
        out.push('\n');
    }
    let used = report.rules.iter().filter(|r| r.applied > 0).count();
    let _ = writeln!(
        out,
        "\n{} errors, {} warnings, {} infos in {} exchanges; {used} of {} rules applied",
        report.count(Severity::Error),
        report.count(Severity::Warning),
        report.count(Severity::Info),
        report.exchanges,
        report.rules.len(),
    );
    out
}

/// Keeps text from traffic from controlling the terminal.
fn clean(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { '\u{fffd}' } else { c })
        .collect()
}

/// The report as JSON.
pub fn json(report: &Report) -> String {
    let mut text = serde_json::to_string_pretty(report).expect("a report is always valid JSON");
    text.push('\n');
    text
}

/// The report as SARIF 2.1.0 for code scanning.
pub fn sarif(report: &Report) -> String {
    let used: Vec<_> = report.rules.iter().filter(|r| r.failed > 0).collect();
    let rules: Vec<Value> = used
        .iter()
        .map(|r| {
            let mut rule = json!({
                "id": r.id,
                "shortDescription": { "text": r.summary },
                "help": { "text": format!("{} {}", r.source, r.url).trim() },
            });
            if !r.url.is_empty() {
                rule["helpUri"] = json!(r.url);
            }
            rule
        })
        .collect();
    let results: Vec<Value> = report
        .findings
        .iter()
        .map(|f| {
            let level = match f.severity {
                Severity::Error => "error",
                Severity::Warning => "warning",
                Severity::Info => "note",
            };
            json!({
                "ruleId": f.rule,
                "ruleIndex": used.iter().position(|r| r.id == f.rule),
                "level": level,
                "message": { "text": format!("{}: {}", f.place, f.message) },
                "occurrenceCount": f.count,
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": report.source.replace('\\', "/") },
                        "region": { "startLine": 1 },
                    },
                    "logicalLocations": [{ "fullyQualifiedName": f.place }],
                }],
                "partialFingerprints": {
                    "cassia/v1": format!("{}|{}|{}", f.rule, f.place, f.message),
                },
            })
        })
        .collect();
    let sarif = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": {
                "name": "Cassia",
                "semanticVersion": env!("CARGO_PKG_VERSION"),
                "rules": rules,
            }},
            "results": results,
        }],
    });
    let mut text = serde_json::to_string_pretty(&sarif).expect("always valid JSON");
    text.push('\n');
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_control_is_removed() {
        assert_eq!(clean("a\x1b[2Jb"), "a\u{fffd}[2Jb");
    }
}
