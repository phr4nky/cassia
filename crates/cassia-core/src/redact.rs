//! Hides credentials before anything is stored, printed or given to plugins.
//!
//! Letters and digits become `x`, everything else stays, so rules about the
//! syntax of a value still see what they need.

use bytes::Bytes;
use http::{HeaderName, HeaderValue, header};
use serde_json::Value;

use crate::{Body, Exchange, Headers};

/// Whether a query parameter, form field or JSON member is likely a secret.
pub fn is_secret_name(name: &str) -> bool {
    let plain: String = name
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect::<String>()
        .to_ascii_lowercase();
    const EXACT: [&str; 9] = [
        "auth",
        "code",
        "key",
        "pass",
        "pwd",
        "sid",
        "sig",
        "signature",
        "token",
    ];
    const PART: [&str; 12] = [
        "accesskey",
        "apikey",
        "assertion",
        "authorization",
        "clientsecret",
        "credential",
        "jwt",
        "password",
        "passwd",
        "privatekey",
        "secret",
        "sessionid",
    ];
    EXACT.contains(&plain.as_str())
        || PART.iter().any(|p| plain.contains(p))
        || (plain.ends_with("token") && plain != "nexttoken" && plain != "pagetoken")
}

/// Whether a header field carries credentials.
pub fn is_secret_header(name: &HeaderName) -> bool {
    const NAMES: [HeaderName; 4] = [
        header::AUTHORIZATION,
        header::PROXY_AUTHORIZATION,
        header::COOKIE,
        header::SET_COOKIE,
    ];
    NAMES.contains(name) || is_secret_name(name.as_str())
}

/// Replaces letters and digits.
pub fn mask(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_alphanumeric() { 'x' } else { c })
        .collect()
}

/// A header value without its secret parts.
pub fn header_value(name: &HeaderName, value: &str) -> String {
    if *name == header::SET_COOKIE {
        let (cookie, attributes) = match value.find(';') {
            Some(i) => value.split_at(i),
            None => (value, ""),
        };
        return format!("{}{attributes}", mask_pair(cookie));
    }
    if *name == header::COOKIE {
        let all: Vec<String> = value.split("; ").map(mask_pair).collect();
        return all.join("; ");
    }
    if *name == header::AUTHORIZATION || *name == header::PROXY_AUTHORIZATION {
        return match value.split_once(' ') {
            Some((scheme, rest)) => format!("{scheme} {}", mask(rest)),
            None => mask(value),
        };
    }
    if is_secret_name(name.as_str()) {
        return mask(value);
    }
    if *name == header::LOCATION || *name == header::REFERER || *name == header::CONTENT_LOCATION {
        return target(value);
    }
    value.to_string()
}

fn mask_pair(pair: &str) -> String {
    match pair.split_once('=') {
        Some((name, value)) => format!("{name}={}", mask(value)),
        None => mask(pair),
    }
}

/// A request target or URI without secrets in its query or userinfo.
pub fn target(target: &str) -> String {
    let (target, fragment) = match target.split_once('#') {
        Some((t, f)) => (t, Some(f)),
        None => (target, None),
    };
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (target, None),
    };
    let mut out = match path.split_once("://") {
        Some((scheme, rest)) => {
            let end = rest.find('/').unwrap_or(rest.len());
            match rest[..end].rsplit_once('@') {
                Some((user, host)) => format!("{scheme}://{}@{host}{}", mask(user), &rest[end..]),
                None => path.to_string(),
            }
        }
        None => path.to_string(),
    };
    if let Some(query) = query {
        out.push('?');
        out.push_str(&form(query));
    }
    if let Some(fragment) = fragment {
        out.push('#');
        out.push_str(&form(fragment));
    }
    out
}

fn form(s: &str) -> String {
    let one = |pair: &str| match pair.split_once('=') {
        Some((name, value)) if is_secret_name(name) => format!("{name}={}", mask(value)),
        _ => pair.to_string(),
    };
    s.split('&').map(one).collect::<Vec<_>>().join("&")
}

/// Hides members with secret names; returns whether anything changed.
pub fn json(value: &mut Value) -> bool {
    match value {
        Value::Object(map) => {
            let mut changed = false;
            for (name, value) in map.iter_mut() {
                match value {
                    Value::String(s) if is_secret_name(name) => {
                        *s = mask(s);
                        changed = true;
                    }
                    _ => changed |= json(value),
                }
            }
            changed
        }
        Value::Array(all) => all.iter_mut().fold(false, |changed, v| json(v) | changed),
        _ => false,
    }
}

/// Removes credentials from headers, target and JSON or form content. Secrets
/// in other content, such as HTML, stay.
pub fn exchange(x: &mut Exchange) {
    x.target = target(&x.target);
    for message in [&mut x.request, &mut x.response] {
        for headers in [&mut message.headers, &mut message.trailers] {
            redact_headers(headers);
        }
        let media = message
            .headers
            .get(&header::CONTENT_TYPE)
            .map(str::to_ascii_lowercase);
        let Body::Some {
            bytes: Some(bytes), ..
        } = &mut message.body
        else {
            continue;
        };
        let media = media.unwrap_or_default();
        // Servers often send JSON under another name.
        let looks_like_json = matches!(bytes.trim_ascii_start().first(), Some(b'{' | b'['));
        let replaced: Option<Bytes> = if media.contains("json") || looks_like_json {
            let parsed = serde_json::from_slice::<Value>(bytes).ok();
            parsed.and_then(|mut v| json(&mut v).then(|| v.to_string().into()))
        } else if media.starts_with("application/x-www-form-urlencoded") {
            std::str::from_utf8(bytes).ok().map(|s| form(s).into())
        } else {
            None
        };
        if let Some(new) = replaced {
            // `len` stays the size it had when it was sent.
            *bytes = new;
        }
    }
}

fn redact_headers(headers: &mut Headers) {
    for h in headers.iter_mut() {
        let Some(value) = &h.value else { continue };
        let new = match value.to_str() {
            Ok(text) => header_value(&h.name, text),
            Err(_) if is_secret_header(&h.name) => "x".to_string(),
            Err(_) => continue,
        };
        if let Ok(new) = HeaderValue::from_str(&new) {
            h.value = Some(new);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hides_secrets_only() {
        assert_eq!(
            header_value(&header::AUTHORIZATION, "Bearer abc.DEF-1"),
            "Bearer xxx.xxx-x"
        );
        assert_eq!(
            header_value(&header::SET_COOKIE, "id=a1\"; Path=/; Secure"),
            "id=xx\"; Path=/; Secure"
        );
        assert_eq!(header_value(&header::COOKIE, "a=1; b=22"), "a=x; b=xx");
        assert_eq!(
            target("/a?page=2&access_token=q1"),
            "/a?page=2&access_token=xx"
        );
        assert_eq!(target("https://me:pw@h/p"), "https://xx:xx@h/p");
        let mut v = serde_json::json!({"user": "u", "deep": [{"apiKey": "k1"}]});
        assert!(json(&mut v));
        assert_eq!(
            v,
            serde_json::json!({"user": "u", "deep": [{"apiKey": "xx"}]})
        );
    }
}
