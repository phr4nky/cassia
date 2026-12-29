//! Field values match their grammar.

use cassia_core::grammar::{self, is_token, split_list, split_outside_quotes, trim, uri_ref};
use cassia_core::redact::is_secret_header;
use cassia_core::rule::{RuleDef, TRAFFIC};
use cassia_core::{Header, Message};
use http::HeaderName;
use http::header::*;

use crate::{m, need, s};

/// Name, field, what a value looks like, test, good and bad example value.
type Syntax = (
    HeaderName,
    &'static str,
    fn(&str) -> bool,
    &'static str,
    &'static str,
);

fn list_of(value: &str, member: fn(&str) -> bool) -> bool {
    split_list(value).filter(|m| !m.is_empty()).all(member)
}

fn tokens(value: &str) -> bool {
    list_of(value, is_token)
}

fn weighted(value: &str, item: fn(&str) -> bool) -> bool {
    split_list(value).filter(|m| !m.is_empty()).all(|member| {
        let mut parts = split_outside_quotes(member, b';');
        let first = parts.next().is_some_and(item);
        // Too many decimals of a weight are the business of another rule.
        first
            && parts
                .filter(|p| !p.is_empty())
                .all(|p| grammar::param(p).is_some())
    })
}

fn language(tag: &str) -> bool {
    let mut parts = tag.split('-');
    let first = parts
        .next()
        .is_some_and(|p| (1..=8).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_alphabetic()));
    first
        && parts.all(|p| (1..=8).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_alphanumeric()))
}

fn media_range(value: &str) -> bool {
    match value.split_once('/') {
        Some(("*", sub)) => sub == "*",
        Some((main, sub)) => is_token(main) && is_token(sub),
        None => false,
    }
}

fn entity_tags(value: &str) -> bool {
    value == "*" || list_of(value, |t| grammar::entity_tag(t).is_some())
}

fn date(value: &str) -> bool {
    grammar::http_date(value).is_some()
}

fn host(value: &str) -> bool {
    let (host, port) = match value.rfind(':') {
        Some(i) if !value[i..].contains(']') => (&value[..i], &value[i + 1..]),
        _ => (value, ""),
    };
    let ip6 = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .is_some_and(|h| h.parse::<std::net::Ipv6Addr>().is_ok());
    let name = host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"-._~%!$&'()*+,;=".contains(&b));
    (ip6 || name) && port.bytes().all(|b| b.is_ascii_digit())
}

fn protocols(value: &str) -> bool {
    list_of(value, |p| match p.split_once('/') {
        Some((name, version)) => is_token(name) && is_token(version),
        None => is_token(p),
    })
}

fn via(value: &str) -> bool {
    list_of(value, |member| {
        let mut words = member.split_ascii_whitespace();
        let protocol = words.next().unwrap_or_default();
        let by = words.next();
        let rest = words.collect::<Vec<_>>().join(" ");
        protocol.split('/').count() <= 2
            && protocol.split('/').all(is_token)
            && by.is_some_and(|b| host(b) || is_token(b))
            && (rest.is_empty() || (rest.starts_with('(') && rest.ends_with(')')))
    })
}

fn content_length(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit())
}

fn content_range(value: &str) -> bool {
    match value.split_once(' ') {
        Some((unit, rest)) if !unit.eq_ignore_ascii_case("bytes") => {
            is_token(unit) && !rest.is_empty()
        }
        _ => grammar::content_range(value).is_some(),
    }
}

fn range(value: &str) -> bool {
    match value.split_once('=') {
        Some((unit, set)) if !unit.eq_ignore_ascii_case("bytes") => {
            is_token(unit) && !trim(set).is_empty()
        }
        _ => grammar::byte_ranges(value).is_some(),
    }
}

fn reference(value: &str) -> bool {
    uri_ref(value).is_some()
}

fn absolute_or_path(value: &str) -> bool {
    uri_ref(value).is_some_and(|u| u.fragment.is_none())
}

fn table() -> Vec<Syntax> {
    vec![
        (
            CONTENT_TYPE,
            "a media type",
            |v| grammar::media_type(v).is_some(),
            "text/html; charset=utf-8",
            "html",
        ),
        (
            CONTENT_LENGTH,
            "a decimal number",
            content_length,
            "2",
            "2, 3",
        ),
        (
            CONTENT_ENCODING,
            "a list of content codings",
            tokens,
            "br, gzip",
            "gz ip",
        ),
        (
            CONTENT_LANGUAGE,
            "a list of language tags",
            |v| list_of(v, language),
            "de-CH, en",
            "german_language",
        ),
        (
            CONTENT_LOCATION,
            "a URI without fragment",
            absolute_or_path,
            "/a/1",
            "/a/1#top",
        ),
        (
            CONTENT_RANGE,
            "a range with its complete length",
            content_range,
            "bytes 0-1/5",
            "bytes=0-1/5",
        ),
        (
            LAST_MODIFIED,
            "an HTTP date",
            date,
            "Sun, 06 Nov 1994 08:49:37 GMT",
            "1994-11-06",
        ),
        (
            DATE,
            "an HTTP date",
            date,
            "Sun, 06 Nov 1994 08:49:37 GMT",
            "1994-11-06T08:49:37Z",
        ),
        (
            ETAG,
            "an entity tag in double quotes",
            |v| grammar::entity_tag(v).is_some(),
            "W/\"a1\"",
            "a1",
        ),
        (
            LOCATION,
            "a URI reference",
            reference,
            "/new?x=1#a",
            "/new place",
        ),
        (
            RETRY_AFTER,
            "seconds or an HTTP date",
            |v| content_length(v) || date(v),
            "120",
            "2 minutes",
        ),
        (ALLOW, "a list of methods", tokens, "GET, HEAD", "GET HEAD"),
        (
            SERVER,
            "product names with optional versions",
            |v| grammar::products(v).is_some(),
            "demo/1 (x)",
            "demo/1/2",
        ),
        (
            VARY,
            "a list of field names or *",
            tokens,
            "Accept, Origin",
            "Accept; Origin",
        ),
        (
            ACCEPT_RANGES,
            "a list of range units",
            tokens,
            "bytes",
            "bytes=0",
        ),
        (
            WWW_AUTHENTICATE,
            "a list of challenges",
            |v| grammar::challenges(v).is_some(),
            "Basic realm=\"a\"",
            "realm=\"a\"",
        ),
        (
            PROXY_AUTHENTICATE,
            "a list of challenges",
            |v| grammar::challenges(v).is_some(),
            "Basic realm=\"a\"",
            "realm=\"a\"",
        ),
        (
            UPGRADE,
            "a list of protocols",
            protocols,
            "HTTP/2, websocket",
            "web socket",
        ),
        (
            CONNECTION,
            "a list of tokens",
            tokens,
            "close",
            "keep alive",
        ),
        (
            VIA,
            "a list of protocol versions with hosts",
            via,
            "1.1 proxy.test (x), HTTP/2 b",
            "proxy.test",
        ),
        (
            TRAILER,
            "a list of field names",
            tokens,
            "Expires",
            "Expires; X",
        ),
        (
            ACCEPT,
            "a list of media ranges",
            |v| weighted(v, media_range),
            "text/*;q=0.5, */*",
            "json",
        ),
        (
            ACCEPT_ENCODING,
            "a list of codings",
            |v| weighted(v, is_token),
            "gzip;q=1.0, *;q=0",
            "gz ip",
        ),
        (
            ACCEPT_LANGUAGE,
            "a list of language ranges",
            |v| weighted(v, |l| l == "*" || language(l)),
            "de, *;q=0.1",
            "de_DE",
        ),
        (
            ACCEPT_CHARSET,
            "a list of charsets",
            |v| weighted(v, is_token),
            "utf-8",
            "utf 8",
        ),
        (
            AUTHORIZATION,
            "a scheme with credentials",
            |v| grammar::challenges(v).is_some_and(|c| c.len() == 1),
            "Bearer abc",
            "=abc",
        ),
        (
            PROXY_AUTHORIZATION,
            "a scheme with credentials",
            |v| grammar::challenges(v).is_some_and(|c| c.len() == 1),
            "Basic abc=",
            "=abc",
        ),
        (
            EXPECT,
            "a list of expectations",
            |v| list_of(v, |e| is_token(e) || grammar::param(e).is_some()),
            "100-continue",
            "100 continue",
        ),
        (
            HOST,
            "a host with optional port",
            host,
            "example.test:8080",
            "http://example.test",
        ),
        (
            IF_MATCH,
            "* or entity tags in double quotes",
            entity_tags,
            "\"a\", \"b\"",
            "a",
        ),
        (
            IF_NONE_MATCH,
            "* or entity tags in double quotes",
            entity_tags,
            "*",
            "a",
        ),
        (
            IF_MODIFIED_SINCE,
            "an HTTP date",
            date,
            "Sun, 06 Nov 1994 08:49:37 GMT",
            "yesterday",
        ),
        (
            IF_UNMODIFIED_SINCE,
            "an HTTP date",
            date,
            "Sun, 06 Nov 1994 08:49:37 GMT",
            "yesterday",
        ),
        (
            IF_RANGE,
            "an entity tag or an HTTP date",
            |v| grammar::entity_tag(v).is_some() || date(v),
            "\"a\"",
            "a",
        ),
        (
            RANGE,
            "a unit with ranges",
            range,
            "bytes=0-1, -5",
            "bytes=5-1",
        ),
        (MAX_FORWARDS, "a decimal number", content_length, "3", "-1"),
        (
            REFERER,
            "a URI reference",
            reference,
            "http://example.test/a",
            "http://example.test/a b",
        ),
        (
            USER_AGENT,
            "product names with optional versions",
            |v| grammar::products(v).is_some(),
            "demo/1 (x; y)",
            "(demo)",
        ),
        (
            TE,
            "a list of transfer codings",
            |v| weighted(v, is_token),
            "trailers, deflate;q=0.5",
            "tra ilers",
        ),
        (
            FROM,
            "an email address",
            |v| v.contains('@') && !v.ends_with('@'),
            "a@example.test",
            "somebody",
        ),
    ]
}

/// Fields only requests have.
fn is_request_field(name: &HeaderName) -> bool {
    const NAMES: [HeaderName; 19] = [
        ACCEPT,
        ACCEPT_ENCODING,
        ACCEPT_LANGUAGE,
        ACCEPT_CHARSET,
        AUTHORIZATION,
        PROXY_AUTHORIZATION,
        EXPECT,
        HOST,
        IF_MATCH,
        IF_NONE_MATCH,
        IF_MODIFIED_SINCE,
        IF_UNMODIFIED_SINCE,
        IF_RANGE,
        RANGE,
        MAX_FORWARDS,
        REFERER,
        USER_AGENT,
        TE,
        FROM,
    ];
    NAMES.contains(name)
}

/// Quotes a value for a message, unless it can be a secret.
pub fn show(name: &HeaderName, value: &str) -> String {
    match is_secret_header(name) {
        true => format!("the value of {name}"),
        false => format!("`{name}: {value}`"),
    }
}

fn syntax((name, what, valid, good, bad): Syntax) -> RuleDef {
    let request = is_request_field(&name);
    let summary = format!("The value of {} has to be {what}.", title(&name));
    let field = name.clone();
    let id = format!("valid-{name}");
    let rule = m(&id, "2.2", covers(&name), &summary).check(move |x| {
        let message = if request { &x.request } else { &x.response };
        match message.headers.values(&field).find(|v| !valid(v)) {
            Some(value) => Err(format!("{} is not {what}", show(&field, value))),
            None => Ok(()),
        }
    });
    let title = title(&name);
    if request {
        let rule = rule.client().on_request(&name);
        // OpenAPI ignores header parameters with these names.
        let rule = if name == ACCEPT || name == AUTHORIZATION {
            rule.modes(TRAFFIC)
        } else {
            rule
        };
        rule.good(&format!("GET / | {title}: {good} => 200"))
            .bad(&format!("GET / | {title}: {bad} => 200"))
    } else {
        let body = if name == CONTENT_LENGTH { " || ab" } else { "" };
        let rule = rule
            .on_response(&name)
            .good(&format!("GET / => 200 | {title}: {good}{body}"))
            .bad(&format!("GET / => 200 | {title}: {bad}{body}"));
        // OpenAPI ignores a header parameter called Content-Type.
        if name == CONTENT_TYPE {
            rule.modes(TRAFFIC)
        } else {
            rule
        }
    }
}

fn covers(name: &HeaderName) -> &'static [&'static str] {
    if *name == CONTENT_LENGTH {
        &["2.2#8", "8.6#10"]
    } else {
        &["2.2#8"]
    }
}

fn title(name: &HeaderName) -> String {
    let word = |w: &str| match w {
        "www" => "WWW".to_string(),
        "te" => "TE".to_string(),
        "etag" => "ETag".to_string(),
        w => w[..1].to_ascii_uppercase() + &w[1..],
    };
    name.as_str()
        .split('-')
        .map(word)
        .collect::<Vec<_>>()
        .join("-")
}

const DATES: [HeaderName; 4] = [DATE, LAST_MODIFIED, IF_MODIFIED_SINCE, IF_UNMODIFIED_SINCE];
const LISTS: [HeaderName; 15] = [
    ACCEPT,
    ACCEPT_ENCODING,
    ACCEPT_LANGUAGE,
    ACCEPT_RANGES,
    ALLOW,
    CONNECTION,
    CONTENT_ENCODING,
    CONTENT_LANGUAGE,
    IF_MATCH,
    IF_NONE_MATCH,
    TE,
    TRAILER,
    UPGRADE,
    VARY,
    VIA,
];
const SINGLE: [HeaderName; 23] = [
    AGE,
    AUTHORIZATION,
    CONTENT_LENGTH,
    CONTENT_LOCATION,
    CONTENT_RANGE,
    CONTENT_TYPE,
    DATE,
    ETAG,
    EXPIRES,
    FROM,
    HOST,
    IF_MODIFIED_SINCE,
    IF_RANGE,
    IF_UNMODIFIED_SINCE,
    LAST_MODIFIED,
    LOCATION,
    MAX_FORWARDS,
    PROXY_AUTHORIZATION,
    RANGE,
    REFERER,
    RETRY_AFTER,
    SERVER,
    USER_AGENT,
];
const WITH_PARAMS: [HeaderName; 6] = [
    ACCEPT,
    ACCEPT_ENCODING,
    ACCEPT_LANGUAGE,
    CONTENT_TYPE,
    PROXY_AUTHENTICATE,
    WWW_AUTHENTICATE,
];
const REFERENCES: [HeaderName; 3] = [CONTENT_LOCATION, LOCATION, REFERER];

/// The first field line with one of these names whose value fails a test.
fn find<'a>(
    message: &'a Message,
    names: &[HeaderName],
    bad: impl Fn(&str) -> bool,
) -> Option<(&'a Header, &'a str)> {
    message
        .headers
        .iter()
        .filter(|h| names.contains(&h.name))
        .find_map(|h| {
            let value = h.value.as_ref()?.to_str().ok()?;
            bad(value).then_some((h, value))
        })
}

fn has_any(x: &cassia_core::Exchange, names: &[HeaderName]) -> bool {
    x.sent().any(|(_, m)| {
        m.headers
            .iter()
            .any(|h| names.contains(&h.name) && h.value.is_some())
    })
}

/// A sender rule over the values of some fields.
fn values(
    rule: RuleDef,
    names: &'static [HeaderName],
    bad: fn(&str) -> bool,
    what: &'static str,
) -> RuleDef {
    rule.sender()
        .when(move |x| has_any(x, names))
        .check(move |x| {
            for (side, message) in x.sent() {
                if let Some((h, value)) = find(message, names, bad) {
                    return Err(format!("{} of the {side} {what}", show(&h.name, value)));
                }
            }
            Ok(())
        })
}

/// The text outside of quoted strings.
fn outside_quotes(value: &str) -> String {
    let (mut out, mut quoted, mut escaped) = (String::new(), false, false);
    for c in value.chars() {
        match c {
            _ if escaped => escaped = false,
            '\\' if quoted => escaped = true,
            '"' => {
                quoted = !quoted;
                out.push('"');
            }
            c if !quoted => out.push(c),
            _ => {}
        }
    }
    out
}

/// Whether a backslash stands before anything but the given characters.
fn needless_escape(text: &str, needed: &[char]) -> bool {
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '\\' && chars.next().is_some_and(|c| !needed.contains(&c)) {
            return true;
        }
    }
    false
}

pub fn rules() -> Vec<RuleDef> {
    let mut all: Vec<RuleDef> = table().into_iter().map(syntax).collect();
    all.extend([
        values(
            m(
                "date-format",
                "5.6.7",
                &["5.6.7#2", "5.6.7#3"],
                "Dates have to be sent as IMF-fixdate, like `Sun, 06 Nov 1994 08:49:37 GMT`.",
            ),
            &DATES,
            |v| grammar::http_date(v).is_some() && !grammar::is_imf_fixdate(v),
            "uses an obsolete date format",
        )
        .good("GET / => 200 | Date: Sun, 06 Nov 1994 08:49:37 GMT")
        .bad("GET / => 200 | Date: Sunday, 06-Nov-94 08:49:37 GMT"),
        values(
            m(
                "empty-list-member",
                "5.6.1.1",
                &["5.6.1.1#1"],
                "Lists must not have empty members.",
            ),
            &LISTS,
            |v| !trim(v).is_empty() && split_list(v).any(str::is_empty),
            "has an empty list member",
        )
        .good("GET / => 200 | Vary: Accept, Origin")
        .bad("GET / => 200 | Vary: Accept,, Origin"),
        values(
            m(
                "space-around-equals",
                "5.6.3",
                &["5.6.3#4"],
                "There must not be whitespace around the `=` of a parameter.",
            ),
            &WITH_PARAMS,
            |v| {
                let bare = outside_quotes(v);
                bare.contains(" =")
                    || bare.contains("= ")
                    || bare.contains("\t=")
                    || bare.contains("=\t")
            },
            "has whitespace around `=`",
        )
        .modes(TRAFFIC)
        .good("GET / => 200 | Content-Type: text/html; charset=utf-8 || a")
        .bad("GET / => 200 | Content-Type: text/html; charset = utf-8 || a"),
        values(
            s(
                "single-space",
                "5.6.3",
                &["5.6.3#1", "5.6.3#2", "5.6.3#3"],
                "Whitespace between list members, parameters and words should be one space.",
            ),
            &LISTS,
            |v| {
                let bare = outside_quotes(v);
                bare.contains("  ") || bare.contains('\t')
            },
            "has more whitespace than one space",
        )
        .good("GET / => 200 | Allow: GET, HEAD")
        .bad("GET / => 200 | Allow: GET,   HEAD"),
        values(
            s(
                "needless-escape",
                "5.6.4",
                &["5.6.4#2"],
                "In quoted strings only `\"` and `\\` should be escaped.",
            ),
            &WITH_PARAMS,
            |v| v.contains('"') && needless_escape(v, &['"', '\\']),
            "escapes a character that needs no escape",
        )
        .good("GET / => 401 | WWW-Authenticate: Basic realm=\"a \\\"b\\\"\"")
        .bad("GET / => 401 | WWW-Authenticate: Basic realm=\"\\a\""),
        values(
            s(
                "needless-comment-escape",
                "5.6.4",
                &["5.6.4#3"],
                "In comments only parentheses and `\\` should be escaped.",
            ),
            &[SERVER, USER_AGENT, VIA],
            |v| needless_escape(v, &['(', ')', '\\']),
            "escapes a character that needs no escape",
        )
        .good("GET / => 200 | Server: demo (a \\) b)")
        .bad("GET / => 200 | Server: demo (\\a)"),
        m(
            "repeated-field",
            "5.3",
            &["5.3#2"],
            "Fields that are not lists must be sent once.",
        )
        .sender()
        .modes(TRAFFIC)
        .when(|x| {
            x.sent()
                .any(|(_, m)| m.headers.iter().any(|h| SINGLE.contains(&h.name)))
        })
        .check(|x| {
            for (side, message) in x.sent() {
                if let Some(name) = SINGLE.iter().find(|n| message.headers.count(n) > 1) {
                    return Err(format!("the {side} has {name} more than once"));
                }
            }
            Ok(())
        })
        .good("GET / => 200 | ETag: \"a\"")
        .bad("GET / => 200 | ETag: \"a\" | ETag: \"b\""),
        values(
            m(
                "uri-userinfo",
                "4.2.4",
                &["4.2.4#1"],
                "URIs in messages must not contain a user name or password.",
            ),
            &REFERENCES,
            |v| {
                uri_ref(v).is_some_and(|u| {
                    is_http(u.scheme) && u.authority.is_some_and(|a| a.contains('@'))
                })
            },
            "contains user information",
        )
        .good("GET / => 302 | Location: https://example.test/")
        .bad("GET / => 302 | Location: https://me@example.test/"),
        values(
            m(
                "uri-empty-host",
                "4.2.2",
                &["4.2.1#1", "4.2.2#1"],
                "http and https URIs must have a host.",
            ),
            &REFERENCES,
            |v| {
                uri_ref(v).is_some_and(|u| {
                    is_http(u.scheme)
                        && u.authority
                            .is_none_or(|a| a.is_empty() || a.starts_with(':'))
                })
            },
            "has no host",
        )
        .good("GET / => 302 | Location: https://example.test/")
        .bad("GET / => 302 | Location: https:///a"),
    ]);
    all
}

fn is_http(scheme: Option<&str>) -> bool {
    scheme.is_some_and(|s| s.eq_ignore_ascii_case("http") || s.eq_ignore_ascii_case("https"))
}

/// Used by other rules: the check result for one needed field.
pub fn needs(x: &cassia_core::Exchange, name: &HeaderName) -> cassia_core::rule::Check {
    need(
        x.response.headers.has(name),
        format!("{} is missing", title(name)),
    )
}
