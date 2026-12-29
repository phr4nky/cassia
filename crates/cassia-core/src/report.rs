//! What a run found.

use serde::Serialize;

use crate::rule::{Mode, Strength};

/// How bad a finding is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Worth knowing.
    Info,
    /// A recommendation is not followed.
    Warning,
    /// A requirement is violated.
    Error,
}

/// A violation, once per rule, place and message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Finding {
    /// The rule.
    pub rule: String,
    /// How bad it is.
    pub severity: Severity,
    /// Method, route and status.
    pub place: String,
    /// What is wrong.
    pub message: String,
    /// How often it happened.
    pub count: u64,
    /// Positions of the first occurrences in the source.
    pub positions: Vec<u64>,
}

/// How often a rule applied.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RuleResult {
    /// The rule.
    pub id: String,
    /// The requirement.
    pub summary: String,
    /// Where it is written.
    pub source: String,
    /// Link to the source.
    pub url: String,
    /// Strength of the requirement.
    pub strength: Strength,
    /// Exchanges it was applied to.
    pub applied: u64,
    /// Exchanges that violated it.
    pub failed: u64,
}

/// The result of a run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Report {
    /// Version of this format.
    pub format: u32,
    /// What was looked at.
    pub mode: Mode,
    /// File or URL that was looked at.
    pub source: String,
    /// Number of exchanges.
    pub exchanges: u64,
    /// Violations: worst first, then by rule and place.
    pub findings: Vec<Finding>,
    /// All rules that ran.
    pub rules: Vec<RuleResult>,
    /// Things worth knowing that do not affect the result.
    pub notes: Vec<String>,
    /// Things that kept Cassia from checking everything.
    pub problems: Vec<String>,
}

impl Report {
    /// Number of findings with this severity.
    pub fn count(&self, severity: Severity) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity == severity)
            .count()
    }

    /// The worst severity.
    pub fn worst(&self) -> Option<Severity> {
        self.findings.iter().map(|f| f.severity).max()
    }

    /// The result of a rule that ran.
    pub fn rule(&self, id: &str) -> Option<&RuleResult> {
        self.rules.iter().find(|r| r.id == id)
    }
}
