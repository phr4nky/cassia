//! Cassia rules for HTTP semantics, RFC 9110.
//!
//! [`COVERAGE`] says for every requirement of the RFC which rule checks it,
//! or why traffic cannot show whether it is met.

mod rules;

use cassia_core::rule::{RuleDef, RuleSet, must, should};

/// Requirements that no rule checks, with the reason.
///
/// Each line is `section#number<TAB>reason`; numbers count the requirement
/// keywords within a section.
pub const COVERAGE: &str = include_str!("../coverage.tsv");

/// Every requirement keyword of the RFC as `section#number<TAB>keyword`.
pub const REQUIREMENTS: &str = include_str!("../requirements.tsv");

/// All rules of this set.
pub fn rules() -> RuleSet {
    let all = [
        rules::syntax::rules(),
        rules::messages::rules(),
        rules::methods::rules(),
        rules::conditions::rules(),
        rules::ranges::rules(),
        rules::status::rules(),
        rules::negotiation::rules(),
    ];
    all.into_iter().flatten().collect()
}

fn source(rule: RuleDef, section: &str) -> RuleDef {
    rule.source(
        &format!("RFC 9110, section {section}"),
        &format!("https://www.rfc-editor.org/rfc/rfc9110.html#section-{section}"),
    )
}

/// A rule for a `MUST` in a section.
fn m(name: &str, section: &str, covers: &[&str], summary: &str) -> RuleDef {
    source(must(&format!("rfc9110/{name}"), summary), section).covers(covers)
}

/// A rule for a `SHOULD` in a section.
fn s(name: &str, section: &str, covers: &[&str], summary: &str) -> RuleDef {
    source(should(&format!("rfc9110/{name}"), summary), section).covers(covers)
}

/// Fine if the condition holds, otherwise a violation with this message.
fn need(condition: bool, message: impl Into<String>) -> cassia_core::rule::Check {
    if condition {
        Ok(())
    } else {
        Err(message.into())
    }
}
