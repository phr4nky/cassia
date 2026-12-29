//! Cassia rules for cookies, following draft 22 of RFC 6265bis.
//!
//! Messages name cookies but never contain their values.

use std::time::Duration;

use cassia_core::Exchange;
use cassia_core::grammar::{http_date, is_imf_fixdate, is_token};
use cassia_core::rule::{Check, RuleDef, RuleSet, TRAFFIC, must, should};
use http::header::{DATE, SET_COOKIE};

/// Requirements that no rule checks, with the reason.
pub const COVERAGE: &str = include_str!("../coverage.txt");

/// Every requirement keyword of the draft.
pub const REQUIREMENTS: &str = include_str!("../requirements.txt");

/// Browsers ignore a cookie whose name and value are longer.
const MAX_PAIR: usize = 4096;
/// Browsers ignore an attribute that is longer.
const MAX_ATTRIBUTE: usize = 1024;
/// Browsers shorten a longer lifetime.
const MAX_LIFETIME: u64 = 400 * 24 * 60 * 60;

/// A parsed `Set-Cookie` value.
struct Cookie<'a> {
    name: &'a str,
    value: &'a str,
    attributes: Vec<(&'a str, &'a str)>,
    raw: &'a str,
}

impl<'a> Cookie<'a> {
    fn parse(raw: &'a str) -> Self {
        let mut parts = raw.split(';');
        let pair = parts.next().unwrap_or_default();
        let (name, value) = pair.split_once('=').unwrap_or(("", pair));
        let split = |a: &'a str| a.split_once('=').unwrap_or((a, ""));
        let attributes = parts
            .map(split)
            .map(|(n, v)| (n.trim(), v.trim()))
            .collect();
        Self {
            name: name.trim(),
            value: value.trim(),
            attributes,
            raw,
        }
    }

    fn get(&self, name: &str) -> Option<&'a str> {
        // The last one counts.
        self.attributes
            .iter()
            .rev()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| *v)
    }

    fn has(&self, name: &str) -> bool {
        self.get(name).is_some()
    }

    fn prefix(&self, prefix: &str) -> bool {
        self.name
            .get(..prefix.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(prefix))
    }

    fn label(&self) -> String {
        if self.name.is_empty() {
            "a cookie without a name".into()
        } else {
            format!("the cookie `{}`", self.name)
        }
    }
}

fn cookies(x: &Exchange) -> impl Iterator<Item = Cookie<'_>> {
    x.response.headers.values(&SET_COOKIE).map(Cookie::parse)
}

fn is_cookie_octet(b: u8) -> bool {
    matches!(b, 0x21 | 0x23..=0x2b | 0x2d..=0x3a | 0x3c..=0x5b | 0x5d..=0x7e)
}

/// Judges each cookie; the function returns what is wrong with it.
fn each(
    rule: RuleDef,
    section: &str,
    covers: &[&str],
    judge: fn(&Exchange, &Cookie<'_>) -> Option<&'static str>,
) -> RuleDef {
    let source = format!("RFC 6265bis (draft 22), section {section}");
    let url = format!(
        "https://www.ietf.org/archive/id/draft-ietf-httpbis-rfc6265bis-22.html#section-{section}"
    );
    rule.source(&source, &url)
        .covers(covers)
        .on_response(&SET_COOKIE)
        .when(|x| cookies(x).next().is_some())
        .check(move |x| -> Check {
            for cookie in cookies(x) {
                if let Some(problem) = judge(x, &cookie) {
                    return Err(format!("{} {problem}", cookie.label()));
                }
            }
            Ok(())
        })
}

/// All rules of this set.
pub fn rules() -> RuleSet {
    let long = "x".repeat(MAX_PAIR + 1);
    [
        each(must("cookies/syntax", "Name and value of a cookie may only have certain characters."), "4.1.1", &["4.1.1#1", "1#1"], |_, c| {
            let value = c.value.strip_prefix('"').and_then(|v| v.strip_suffix('"')).unwrap_or(c.value);
            if !c.name.is_empty() && !is_token(c.name) {
                Some("has a name with characters that are not allowed")
            } else if !value.bytes().all(is_cookie_octet) {
                Some("has a value with characters that are not allowed")
            } else {
                None
            }
        })
        .good("GET / => 200 | Set-Cookie: a=\"b\"; Path=/")
        .bad("GET / => 200 | Set-Cookie: a=b c"),
        each(must("cookies/name-missing", "A cookie must have a name."), "4.1.1", &["4.1.1#2"], |_, c| {
            c.name.is_empty().then_some("was sent")
        })
        .good("GET / => 200 | Set-Cookie: a=b")
        .bad("GET / => 200 | Set-Cookie: =b"),
        each(must("cookies/attribute-spaces", "Attributes must not have needless whitespace around them."), "4.1.1", &["4.1.1#4"], |_, c| {
            let bad = c.raw.split(';').skip(1).any(|a| a.trim() != a.strip_prefix(' ').unwrap_or(a) || a.trim().is_empty());
            bad.then_some("has an attribute with extra whitespace or an empty one")
        })
        .good("GET / => 200 | Set-Cookie: a=b; Path=/; Secure")
        .bad("GET / => 200 | Set-Cookie: a=b;  Path=/; Secure"),
        each(must("cookies/repeated-attribute", "An attribute must appear only once per cookie."), "4.1.1", &["4.1.1#5"], |_, c| {
            let names: Vec<String> = c.attributes.iter().map(|(n, _)| n.to_ascii_lowercase()).collect();
            let twice = names.iter().enumerate().any(|(i, n)| names[..i].contains(n));
            twice.then_some("has an attribute more than once")
        })
        .good("GET / => 200 | Set-Cookie: a=b; Path=/")
        .bad("GET / => 200 | Set-Cookie: a=b; Path=/; path=/x"),
        each(must("cookies/repeated-cookie", "A response must not set a cookie twice."), "4.1.1", &["4.1.1#6"], |x, c| {
            let same = cookies(x).filter(|o| o.name == c.name).count();
            (same > 1).then_some("is set more than once")
        })
        .modes(TRAFFIC)
        .good("GET / => 200 | Set-Cookie: a=b | Set-Cookie: c=d")
        .bad("GET / => 200 | Set-Cookie: a=b | Set-Cookie: a=d"),
        each(must("cookies/combined", "Cookies must not be combined in one Set-Cookie field."), "3", &["3#1"], |_, c| {
            // A comma is only right in the date of Expires.
            let combined = c.raw.split(';').any(|part| {
                let expires = part.trim_start().get(..8).is_some_and(|p| p.eq_ignore_ascii_case("expires="));
                let rest = if expires { part.splitn(3, ',').nth(2) } else { part.split_once(',').map(|(_, r)| r) };
                rest.is_some_and(|r| r.trim_start().split('=').next().is_some_and(|n| r.contains('=') && is_token(n)))
            });
            combined.then_some("is followed by another one in the same field")
        })
        .good("GET / => 200 | Set-Cookie: a=b; Expires=Sun, 06 Nov 2095 08:49:37 GMT")
        .bad("GET / => 200 | Set-Cookie: a=b; Path=/, c=d; Path=/"),
        each(should("cookies/expires-format", "Expires should have a date like `Sun, 06 Nov 1994 08:49:37 GMT`."), "4.1.1", &["4.1.1#7"], |_, c| {
            c.get("expires").is_some_and(|e| !is_imf_fixdate(e)).then_some("has an Expires attribute in another format")
        })
        .good("GET / => 200 | Set-Cookie: a=b; Expires=Sun, 06 Nov 1994 08:49:37 GMT")
        .bad("GET / => 200 | Set-Cookie: a=b; Expires=Sun, 06-Nov-94 08:49:37 GMT"),
        each(must("cookies/max-age-format", "Max-Age has to be a number."), "4.1.1", &["4.1.1#1"], |_, c| {
            let valid = |v: &str| {
                let digits = v.strip_prefix('-').unwrap_or(v);
                !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
            };
            c.get("max-age").is_some_and(|v| !valid(v)).then_some("has a Max-Age that is not a number")
        })
        .good("GET / => 200 | Set-Cookie: a=b; Max-Age=60")
        .bad("GET / => 200 | Set-Cookie: a=b; Max-Age=1h"),
        each(must("cookies/same-site-value", "SameSite has to be Strict, Lax or None."), "4.1.1", &["4.1.1#1"], |_, c| {
            let known = |v: &str| ["strict", "lax", "none"].contains(&v.to_ascii_lowercase().as_str());
            c.get("samesite").is_some_and(|v| !known(v)).then_some("has an unknown SameSite value")
        })
        .good("GET / => 200 | Set-Cookie: a=b; SameSite=Lax")
        .bad("GET / => 200 | Set-Cookie: a=b; SameSite=Yes"),
        each(must("cookies/same-site-none", "Browsers drop cookies with SameSite=None that are not Secure."), "4.1.2.7", &[], |_, c| {
            let none = c.get("samesite").is_some_and(|v| v.eq_ignore_ascii_case("none"));
            (none && !c.has("secure")).then_some("has SameSite=None without Secure")
        })
        .good("GET / => 200 | Set-Cookie: a=b; SameSite=None; Secure")
        .bad("GET / => 200 | Set-Cookie: a=b; SameSite=None"),
        each(must("cookies/secure-prefix", "Cookies whose name starts with `__Secure-` need the Secure attribute."), "4.1.3.1", &[], |_, c| {
            (c.prefix("__Secure-") && !c.has("secure")).then_some("is not Secure")
        })
        .good("GET / => 200 | Set-Cookie: __Secure-a=b; Secure")
        .bad("GET / => 200 | Set-Cookie: __Secure-a=b"),
        each(must("cookies/host-prefix", "Cookies whose name starts with `__Host-` need Secure and `Path=/` and no Domain."), "4.1.3.2", &[], |_, c| {
            let fine = c.has("secure") && c.get("path") == Some("/") && !c.has("domain");
            (c.prefix("__Host-") && !fine).then_some("does not have Secure and Path=/ or has a Domain")
        })
        .good("GET / => 200 | Set-Cookie: __Host-a=b; Secure; Path=/")
        .bad("GET / => 200 | Set-Cookie: __Host-a=b; Secure"),
        each(should("cookies/insecure", "Cookies sent over TLS should be Secure."), "8.3", &["8.3#3"], |_, c| {
            // Deleting a cookie is fine without it.
            let deletes = c.value.is_empty() || c.get("max-age").is_some_and(|m| m == "0" || m.starts_with('-'));
            (!c.has("secure") && !deletes).then_some("is not Secure")
        })
        .modes(TRAFFIC)
        .when(|x| x.secure == Some(true))
        .good("GET https://a.test/ => 200 | Set-Cookie: a=b; Secure")
        .bad("GET https://a.test/ => 200 | Set-Cookie: a=b"),
        each(should("cookies/secure-over-http", "Cookies should only be used over TLS if they need security."), "8.3", &["8.3#2"], |_, c| {
            c.has("secure").then_some("is Secure, but was set without TLS, so browsers drop it")
        })
        .modes(TRAFFIC)
        .when(|x| {
            // Browsers trust the own computer.
            let host = x.authority.as_deref().unwrap_or_default();
            let own = host.starts_with("localhost") || host.starts_with("127.") || host.starts_with("[::1]");
            x.secure == Some(false) && !own
        })
        .good("GET http://a.test/ => 200 | Set-Cookie: a=b")
        .bad("GET http://a.test/ => 200 | Set-Cookie: a=b; Secure"),
        each(should("cookies/size", "Browsers ignore cookies above 4096 bytes and attributes above 1024 bytes."), "5.6", &["6.1#3", "4.2.1#1"], |_, c| {
            let big = c.name.len() + c.value.len() > MAX_PAIR || c.attributes.iter().any(|(_, v)| v.len() > MAX_ATTRIBUTE);
            big.then_some("is too large")
        })
        .good("GET / => 200 | Set-Cookie: a=b")
        .bad(&format!("GET / => 200 | Set-Cookie: a={long}")),
        each(should("cookies/lifetime", "Cookies should not live longer than needed; browsers stop at 400 days."), "5.5", &["7.4#1"], |x, c| {
            let max_age = c.get("max-age").and_then(|m| m.parse::<u64>().ok());
            let expires = || {
                let now = x.response.headers.get(&DATE).and_then(http_date).or(x.received)?;
                http_date(c.get("expires")?)?.duration_since(now).ok().as_ref().map(Duration::as_secs)
            };
            max_age.or_else(expires).is_some_and(|s| s > MAX_LIFETIME).then_some("lives longer than 400 days")
        })
        .good("GET / => 200 | Set-Cookie: a=b; Max-Age=34560000")
        .bad("GET / => 200 | Set-Cookie: a=b; Max-Age=63072000")
        .bad("GET / => 200 | Date: Sun, 06 Nov 1994 08:49:37 GMT | Set-Cookie: a=b; Expires=Sun, 06 Nov 2044 08:49:37 GMT"),
    ]
    .into_iter()
    .collect()
}
