//! Exchanges as short text, for the examples of rules.
//!
//! ```text
//! GET /a?b=1 | Accept: text/html => 200 | Content-Type: text/html || <p>
//! ```
//!
//! ` | ` separates header fields, ` || ` starts the content, ` => ` the
//! response and ` && ` another exchange. A field that starts with `^` is a
//! trailer. An absolute URL sets scheme and authority; the default is
//! `http://example.test`. `HTTP/1.0` may follow the target or the status, and
//! `@1000000000` the status: the time of arrival in Unix seconds. Content can
//! have the escapes `\r`, `\n` and `\xff`.

use std::time::{Duration, UNIX_EPOCH};

use bytes::Bytes;
use http::{HeaderName, HeaderValue, Method, Version};

use crate::{Body, Exchange, Message, Origin};

/// Parses the exchanges of an example.
pub fn parse(text: &str, origin: Origin) -> Result<Vec<Exchange>, String> {
    let all = text.split(" && ").enumerate();
    all.map(|(i, t)| {
        let mut x = one(t.trim(), origin).map_err(|e| format!("{e} in `{t}`"))?;
        x.position = Some(i as u64);
        Ok(x)
    })
    .collect()
}

fn one(text: &str, origin: Origin) -> Result<Exchange, String> {
    let (request, response) = text.split_once(" => ").ok_or("` => ` is missing")?;
    let (line, request) = message(request)?;
    let mut words = line.split(' ');
    let method: Method = words
        .next()
        .unwrap_or_default()
        .parse()
        .map_err(|_| "bad method")?;
    let target = words.next().ok_or("no target")?;
    let request_version = version(words.next())?;
    let (status, response) = message(response)?;
    let mut words = status.split(' ');
    let status = words.next().unwrap_or_default();
    let status = status.parse().map_err(|_| "bad status")?;

    let (mut secure, mut authority, mut path) = (false, "example.test", target);
    if let Some((scheme, rest)) = target.split_once("://") {
        let end = rest.find('/').unwrap_or(rest.len());
        (secure, authority) = (scheme == "https", &rest[..end]);
        path = if end == rest.len() { "/" } else { &rest[end..] };
    }
    let mut x = Exchange::new(origin, method, path, status);
    x.secure = Some(secure);
    x.authority = Some(authority.to_string());
    x.request_version = Some(request_version);
    let mut next = words.next();
    if let Some(at) = next.and_then(|w| w.strip_prefix('@')) {
        let at = at.parse().map_err(|_| "bad time")?;
        x.received = Some(UNIX_EPOCH + Duration::from_secs(at));
        next = None;
    }
    x.response_version = Some(version(next)?);
    (x.request, x.response) = (request, response);
    Ok(x)
}

fn version(word: Option<&str>) -> Result<Version, String> {
    match word {
        None | Some("HTTP/1.1") => Ok(Version::HTTP_11),
        Some("HTTP/1.0") => Ok(Version::HTTP_10),
        Some("HTTP/2") => Ok(Version::HTTP_2),
        Some(other) => Err(format!("unknown version {other}")),
    }
}

fn message(text: &str) -> Result<(&str, Message), String> {
    let (head, body) = match text.split_once(" || ") {
        Some((head, body)) => (head, Body::from_bytes(Bytes::from(unescape(body)))),
        None => (text, Body::Empty),
    };
    let mut parts = head.split(" | ");
    let line = parts.next().unwrap_or_default().trim();
    let mut out = Message {
        body,
        ..Default::default()
    };
    for field in parts {
        let (field, trailer) = match field.strip_prefix('^') {
            Some(field) => (field, true),
            None => (field, false),
        };
        let (name, value) = field.split_once(':').ok_or("a field has no `:`")?;
        let name: HeaderName = name.trim().parse().map_err(|_| "bad field name")?;
        let value = value.strip_prefix(' ').unwrap_or(value);
        let value = HeaderValue::from_str(value).map_err(|_| "bad field value")?;
        match trailer {
            true => out.trailers.push(name, value),
            false => out.headers.push(name, value),
        }
    }
    Ok((line, out))
}

fn unescape(s: &str) -> Vec<u8> {
    let (mut out, mut rest) = (Vec::new(), s);
    while let Some(at) = rest.find('\\') {
        out.extend_from_slice(&rest.as_bytes()[..at]);
        rest = &rest[at + 1..];
        let hex = rest.get(1..3).and_then(|h| u8::from_str_radix(h, 16).ok());
        let (byte, used) = match (rest.as_bytes().first(), hex) {
            (Some(b'r'), _) => (b'\r', 1),
            (Some(b'n'), _) => (b'\n', 1),
            (Some(b'x'), Some(byte)) => (byte, 3),
            _ => (b'\\', 0),
        };
        out.push(byte);
        rest = &rest[used..];
    }
    out.extend_from_slice(rest.as_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses() {
        let all = parse(
            "GET https://a.test/x?y | Accept: a/b => 200 HTTP/1.0 | A: 1 | ^T: 2 || hi && HEAD /x => 204",
            Origin::Recorded,
        )
        .unwrap();
        assert_eq!(all.len(), 2);
        let x = &all[0];
        assert_eq!((x.target.as_str(), x.secure), ("/x?y", Some(true)));
        assert_eq!(x.response_version, Some(Version::HTTP_10));
        assert_eq!(x.response.body.len(), Some(2));
        assert_eq!(x.response.trailers.len(), 1);
        assert!(all[1].response.body.is_empty());
        assert!(parse("GET /", Origin::Live).is_err());
    }
}
