//! Cassia rules for HTTP Strict Transport Security, RFC 6797.
//!
//! Whether a connection was secure decides most of them. If that is not
//! known, the rules do not apply.

use cassia_core::Exchange;
use cassia_core::grammar::{is_token, split_outside_quotes, unquote};
use cassia_core::rule::{Check, RuleDef, RuleSet, TRAFFIC, must, should};
use http::header::STRICT_TRANSPORT_SECURITY as STS;
use http::{HeaderName, header};

/// Requirements that no rule checks, with the reason.
pub const COVERAGE: &str = include_str!("../coverage.tsv");

/// Every requirement keyword of the RFC.
pub const REQUIREMENTS: &str = include_str!("../requirements.tsv");

/// Name and value of the directives; empty ones are allowed.
fn directives(value: &str) -> Vec<(&str, Option<&str>)> {
    let split = |d: &'_ str| -> (usize, Option<usize>) { (d.len(), d.find('=')) };
    split_outside_quotes(value, b';')
        .filter(|d| !d.is_empty())
        .map(|d| match split(d) {
            (_, Some(i)) => (d[..i].trim_end(), Some(d[i + 1..].trim_start())),
            _ => (d, None),
        })
        .collect()
}

fn max_age(value: &str) -> Option<String> {
    let all = directives(value);
    let (_, value) = all
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("max-age"))?;
    let raw = (*value)?;
    Some(unquote(raw).unwrap_or_else(|| raw.to_string()))
}

fn rule(rule: RuleDef, section: &str, covers: &[&str]) -> RuleDef {
    let url = format!("https://www.rfc-editor.org/rfc/rfc6797.html#section-{section}");
    rule.source(&format!("RFC 6797, section {section}"), &url)
        .covers(covers)
}

fn value(x: &Exchange) -> &str {
    x.response.headers.get(&STS).unwrap_or_default()
}

fn need(ok: bool, message: impl Into<String>) -> Check {
    if ok { Ok(()) } else { Err(message.into()) }
}

fn is_address(authority: &str) -> bool {
    let host = authority
        .rsplit_once(':')
        .filter(|(_, p)| p.bytes().all(|b| b.is_ascii_digit()))
        .map_or(authority, |(h, _)| h);
    host.starts_with('[') || host.parse::<std::net::Ipv4Addr>().is_ok()
}

/// All rules of this set.
pub fn rules() -> RuleSet {
    let known = |x: &Exchange| x.response.headers.get(&STS).is_some();
    [
        rule(must("hsts/syntax", "Strict-Transport-Security has to be a list of directives."), "6.1", &["7.1#2"])
            .on_response(&STS)
            .when(known)
            .check(|x| {
                let bad = directives(value(x)).into_iter().find(|(name, value)| {
                    !is_token(name) || value.is_some_and(|v| !is_token(v) && unquote(v).is_none())
                });
                bad.map_or(Ok(()), |(name, _)| Err(format!("the directive `{name}` is not valid")))
            })
            .good("GET https://a.test/ => 200 | Strict-Transport-Security: max-age=1; includeSubDomains;")
            .bad("GET https://a.test/ => 200 | Strict-Transport-Security: max-age=1, include SubDomains"),
        rule(must("hsts/max-age", "Strict-Transport-Security needs `max-age` with a number of seconds."), "6.1.1", &["6.1.1#1", "6.1.1#2"])
            .on_response(&STS)
            .when(known)
            .check(|x| match max_age(value(x)) {
                None => Err("max-age is missing".into()),
                Some(age) => {
                    let valid = !age.is_empty() && age.bytes().all(|b| b.is_ascii_digit());
                    need(valid, format!("max-age is `{age}`"))
                }
            })
            .good("GET https://a.test/ => 200 | Strict-Transport-Security: max-age=\"31536000\"")
            .bad("GET https://a.test/ => 200 | Strict-Transport-Security: includeSubDomains")
            .bad("GET https://a.test/ => 200 | Strict-Transport-Security: max-age=1y"),
        rule(must("hsts/repeated-directive", "A directive must appear only once."), "6.1", &["6.1#2"])
            .on_response(&STS)
            .when(known)
            .check(|x| {
                let names: Vec<String> = directives(value(x)).iter().map(|(n, _)| n.to_ascii_lowercase()).collect();
                let twice = names.iter().enumerate().find(|(i, n)| names[..*i].contains(n));
                twice.map_or(Ok(()), |(_, n)| Err(format!("{n} appears more than once")))
            })
            .good("GET https://a.test/ => 200 | Strict-Transport-Security: max-age=1")
            .bad("GET https://a.test/ => 200 | Strict-Transport-Security: max-age=1; Max-Age=2"),
        rule(must("hsts/repeated-field", "Strict-Transport-Security must be sent only once."), "7.1", &["7.1#3"])
            .modes(TRAFFIC)
            .on_response(&STS)
            .check(|x| need(x.response.headers.count(&STS) == 1, "the field was sent more than once"))
            .good("GET https://a.test/ => 200 | Strict-Transport-Security: max-age=1")
            .bad("GET https://a.test/ => 200 | Strict-Transport-Security: max-age=1 | Strict-Transport-Security: max-age=1"),
        rule(must("hsts/insecure", "Strict-Transport-Security must not be sent without TLS."), "7.2", &["7.2#4"])
            .modes(TRAFFIC)
            .on_response(&STS)
            .when(|x| x.secure.is_some())
            .check(|x| need(x.secure == Some(true), "the connection was not secure"))
            .good("GET https://a.test/ => 200 | Strict-Transport-Security: max-age=1")
            .bad("GET http://a.test/ => 200 | Strict-Transport-Security: max-age=1"),
        rule(should("hsts/missing", "A host that uses HSTS should send the field in all secure responses."), "7.1", &["7.1#1"])
            .modes(TRAFFIC)
            .compare(
                |x| {
                    let host = x.authority.clone().filter(|a| x.secure == Some(true) && !is_address(a))?;
                    let has = x.response.headers.has(&STS);
                    Some((host, vec![has.to_string()]))
                },
                |all| {
                    let uses = all.iter().any(|s| s.data[0] == "true");
                    let lacks = all.iter().find(|s| s.data[0] == "false");
                    match lacks {
                        Some(s) if uses => Err(format!("other responses have the field, but {} has not", s.place)),
                        _ => Ok(()),
                    }
                },
            )
            .good("GET https://a.test/ => 200 | Strict-Transport-Security: max-age=1 && GET https://a.test/b => 404 | Strict-Transport-Security: max-age=1")
            .bad("GET https://a.test/ => 200 | Strict-Transport-Security: max-age=1 && GET https://a.test/b => 404"),
        rule(should("hsts/redirect", "A host that uses HSTS should redirect insecure requests permanently to https."), "7.2", &["7.2#1"])
            .modes(TRAFFIC)
            .compare(
                |x| {
                    let host = x.authority.as_deref()?;
                    let name = host.rsplit_once(':').map_or(host, |(h, _)| h).to_ascii_lowercase();
                    let secure = x.secure?;
                    if secure && !x.response.headers.has(&STS) {
                        return None;
                    }
                    let to = x.response.headers.get(&header::LOCATION).unwrap_or_default().to_ascii_lowercase();
                    let good = matches!(x.status, 301 | 308) && to.starts_with("https:");
                    Some((name, vec![secure.to_string(), good.to_string()]))
                },
                |all| {
                    let uses = all.iter().any(|s| s.data[0] == "true");
                    let bad = all.iter().find(|s| s.data[0] == "false" && s.data[1] == "false");
                    match bad {
                        Some(s) if uses => Err(format!("{} without TLS is not a permanent redirect to https", s.place)),
                        _ => Ok(()),
                    }
                },
            )
            .good("GET https://a.test/ => 200 | Strict-Transport-Security: max-age=1 && GET http://a.test/ => 301 | Location: https://a.test/")
            .bad("GET https://a.test/ => 200 | Strict-Transport-Security: max-age=1 && GET http://a.test/ => 200"),
    ]
    .into_iter()
    .collect()
}

/// The field these rules are about.
pub const FIELD: HeaderName = STS;
