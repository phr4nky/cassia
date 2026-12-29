//! Parsers for the parts of field values that rules look at.

use std::time::SystemTime;

/// Whether a byte may be in a token.
pub fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// Whether the text is a token.
pub fn is_token(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(is_tchar)
}

/// Splits at a separator outside of quoted strings; members are trimmed.
pub fn split_outside_quotes(s: &str, separator: u8) -> impl Iterator<Item = &str> {
    let mut rest = Some(s);
    std::iter::from_fn(move || {
        let text = rest?;
        let (mut quoted, mut escaped) = (false, false);
        for (i, b) in text.bytes().enumerate() {
            match b {
                _ if escaped => escaped = false,
                b'\\' if quoted => escaped = true,
                b'"' => quoted = !quoted,
                _ if b == separator && !quoted => {
                    rest = Some(&text[i + 1..]);
                    return Some(trim(&text[..i]));
                }
                _ => {}
            }
        }
        rest = None;
        Some(trim(text))
    })
}

/// Members of a comma-separated list, including empty ones.
pub fn split_list(s: &str) -> impl Iterator<Item = &str> {
    split_outside_quotes(s, b',')
}

/// Removes optional whitespace around a value.
pub fn trim(s: &str) -> &str {
    s.trim_matches([' ', '\t'])
}

/// The content of a quoted string with its escapes resolved.
pub fn unquote(s: &str) -> Option<String> {
    let inner = s.strip_prefix('"')?.strip_suffix('"')?;
    let (mut out, mut escaped) = (String::with_capacity(inner.len()), false);
    for c in inner.chars() {
        match c {
            _ if escaped => {
                out.push(c);
                escaped = false;
            }
            '\\' => escaped = true,
            '"' => return None,
            c if c.is_control() && c != '\t' => return None,
            _ => out.push(c),
        }
    }
    (!escaped && s.len() >= 2).then_some(out)
}

/// One `name=value` parameter; the value is a token or quoted string.
#[derive(Debug, PartialEq, Eq)]
pub struct Param<'a> {
    /// The name as sent.
    pub name: &'a str,
    /// The value as sent, with its quotes.
    pub raw: &'a str,
}

impl Param<'_> {
    /// The value without quotes and escapes.
    pub fn value(&self) -> String {
        unquote(self.raw).unwrap_or_else(|| self.raw.to_string())
    }
}

/// Parses `name=value`; no whitespace is allowed around the `=`.
pub fn param(s: &str) -> Option<Param<'_>> {
    let (name, raw) = s.split_once('=')?;
    let valid = is_token(name) && (is_token(raw) || unquote(raw).is_some());
    valid.then_some(Param { name, raw })
}

/// A media type with its parameters.
#[derive(Debug, PartialEq, Eq)]
pub struct MediaType<'a> {
    /// `text` in `text/html`.
    pub main: &'a str,
    /// `html` in `text/html`.
    pub sub: &'a str,
    /// Parameters in order.
    pub params: Vec<Param<'a>>,
}

impl MediaType<'_> {
    /// Whether this is the given `type/subtype`.
    pub fn is(&self, main: &str, sub: &str) -> bool {
        self.main.eq_ignore_ascii_case(main) && self.sub.eq_ignore_ascii_case(sub)
    }

    /// A parameter's value.
    pub fn param(&self, name: &str) -> Option<String> {
        let found = self
            .params
            .iter()
            .find(|p| p.name.eq_ignore_ascii_case(name));
        found.map(Param::value)
    }

    /// Whether this is JSON or a format based on it.
    pub fn is_json(&self) -> bool {
        let sub = self.sub.to_ascii_lowercase();
        self.main.eq_ignore_ascii_case("application") && (sub == "json" || sub.ends_with("+json"))
    }
}

/// Parses a media type or media range.
pub fn media_type(s: &str) -> Option<MediaType<'_>> {
    let mut parts = split_outside_quotes(s, b';');
    let (main, sub) = parts.next()?.split_once('/')?;
    if !is_token(main) || !is_token(sub) {
        return None;
    }
    // Empty parameters are allowed: `text/html;`.
    let params = parts.filter(|p| !p.is_empty()).map(param);
    let params = params.collect::<Option<Vec<_>>>()?;
    Some(MediaType { main, sub, params })
}

/// An entity tag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EntityTag<'a> {
    /// Marked with `W/`.
    pub weak: bool,
    /// The opaque part with its quotes.
    pub opaque: &'a str,
}

/// Parses an entity tag.
pub fn entity_tag(s: &str) -> Option<EntityTag<'_>> {
    let (weak, opaque) = match s.strip_prefix("W/") {
        Some(rest) => (true, rest),
        None => (false, s),
    };
    let inner = opaque.strip_prefix('"')?.strip_suffix('"')?;
    let valid = opaque.len() >= 2
        && inner
            .bytes()
            .all(|b| b == 0x21 || (0x23..=0x7e).contains(&b) || b >= 0x80);
    valid.then_some(EntityTag { weak, opaque })
}

/// Parses an HTTP date in any of its three formats.
pub fn http_date(s: &str) -> Option<SystemTime> {
    httpdate::parse_http_date(s).ok()
}

/// Whether the value is exactly an IMF-fixdate, the only format to send.
pub fn is_imf_fixdate(s: &str) -> bool {
    http_date(s).is_some_and(|t| httpdate::fmt_http_date(t) == s)
}

/// A byte range of a `Range` field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ByteRange {
    /// `first-` or `first-last`.
    From(u64, Option<u64>),
    /// `-length`.
    Suffix(u64),
}

/// The ranges of a `bytes` range, or `None` if it is another unit or invalid.
pub fn byte_ranges(s: &str) -> Option<Vec<ByteRange>> {
    let (unit, set) = s.split_once('=')?;
    if !unit.eq_ignore_ascii_case("bytes") {
        return None;
    }
    let one = |r: &str| {
        let (first, last) = r.split_once('-')?;
        if first.is_empty() {
            return Some(ByteRange::Suffix(digits(last)?));
        }
        let first = digits(first)?;
        if last.is_empty() {
            return Some(ByteRange::From(first, None));
        }
        let last = digits(last)?;
        (first <= last).then_some(ByteRange::From(first, Some(last)))
    };
    let ranges: Option<Vec<_>> = split_list(set).filter(|m| !m.is_empty()).map(one).collect();
    ranges.filter(|r| !r.is_empty())
}

/// A `Content-Range` value of the unit `bytes`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContentRange {
    /// First and last position, or `None` for an unsatisfied range.
    pub range: Option<(u64, u64)>,
    /// Complete length, if it was given.
    pub complete: Option<u64>,
}

/// Parses `bytes 0-9/100`, `bytes 0-9/*` and `bytes */100`.
pub fn content_range(s: &str) -> Option<ContentRange> {
    let (unit, rest) = s.split_once(' ')?;
    if !unit.eq_ignore_ascii_case("bytes") {
        return None;
    }
    let (range, complete) = rest.split_once('/')?;
    let complete = match complete {
        "*" => None,
        n => Some(digits(n)?),
    };
    if range == "*" {
        return complete.map(|_| ContentRange {
            range: None,
            complete,
        });
    }
    let (first, last) = range.split_once('-')?;
    let (first, last) = (digits(first)?, digits(last)?);
    let valid = first <= last && complete.is_none_or(|c| last < c);
    valid.then_some(ContentRange {
        range: Some((first, last)),
        complete,
    })
}

/// A decimal number without a sign.
pub fn digits(s: &str) -> Option<u64> {
    let valid = !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    valid.then(|| s.parse().ok()).flatten()
}

/// Whether the text is a weight: 0 to 1 with at most three decimals.
pub fn is_qvalue(s: &str) -> bool {
    let (whole, decimals) = s.split_once('.').unwrap_or((s, ""));
    let short = decimals.len() <= 3 && decimals.bytes().all(|b| b.is_ascii_digit());
    match whole {
        "0" => short,
        "1" => short && decimals.bytes().all(|b| b == b'0'),
        _ => false,
    }
}

/// A challenge: a scheme with its parameters or a `token68`.
#[derive(Debug, PartialEq, Eq)]
pub struct Challenge<'a> {
    /// The scheme as sent.
    pub scheme: &'a str,
    /// Its `name=value` parameters as sent.
    pub params: Vec<(&'a str, &'a str)>,
}

/// Parses the challenges of an authentication field; `None` if invalid.
pub fn challenges(s: &str) -> Option<Vec<Challenge<'_>>> {
    let mut all: Vec<Challenge<'_>> = Vec::new();
    for member in split_list(s).filter(|m| !m.is_empty()) {
        // A member is a new challenge or a further parameter of the last one.
        let (scheme, rest) = match member.split_once(' ') {
            Some((scheme, rest)) if is_token(scheme) && !trim(rest).starts_with('=') => {
                (Some(scheme), trim(rest))
            }
            None if is_token(member) => (Some(member), ""),
            _ => (None, member),
        };
        if let Some(scheme) = scheme {
            let params = Vec::new();
            all.push(Challenge { scheme, params });
        }
        if rest.is_empty() {
            continue;
        }
        let last = all.last_mut()?;
        match rest.split_once('=') {
            Some((name, value))
                if is_token(trim(name)) && !value.is_empty() && !value.starts_with('=') =>
            {
                let value = trim(value);
                if !is_token(value) && unquote(value).is_none() {
                    return None;
                }
                last.params.push((trim(name), value));
            }
            // A token68 stands alone behind its scheme.
            _ if scheme.is_some()
                && rest
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-._~+/=".contains(&b)) => {}
            _ => return None,
        }
    }
    (!all.is_empty()).then_some(all)
}

/// Splits `product/version (comment) other` into products; `None` if invalid.
pub fn products(s: &str) -> Option<Vec<(&str, Option<&str>)>> {
    let (mut out, mut rest) = (Vec::new(), trim(s));
    while !rest.is_empty() {
        if rest.starts_with('(') {
            let (mut depth, mut escaped, mut end) = (0, false, None);
            for (i, b) in rest.bytes().enumerate() {
                match b {
                    _ if escaped => escaped = false,
                    b'\\' => escaped = true,
                    b'(' => depth += 1,
                    b')' => depth -= 1,
                    _ => {}
                }
                if depth == 0 {
                    end = Some(i + 1);
                    break;
                }
            }
            if out.is_empty() {
                return None;
            }
            rest = trim(&rest[end?..]);
            continue;
        }
        let end = rest.find([' ', '\t', '(']).unwrap_or(rest.len());
        let (name, version) = match rest[..end].split_once('/') {
            Some((name, version)) => (name, Some(version)),
            None => (&rest[..end], None),
        };
        if !is_token(name) || version.is_some_and(|v| !is_token(v)) {
            return None;
        }
        out.push((name, version));
        rest = trim(&rest[end..]);
    }
    (!out.is_empty()).then_some(out)
}

/// Parts of a URI reference.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct UriRef<'a> {
    /// `https` in `https://a/b`.
    pub scheme: Option<&'a str>,
    /// `user@host:1` in `https://user@host:1/`.
    pub authority: Option<&'a str>,
    /// The path.
    pub path: &'a str,
    /// The part after `?`.
    pub query: Option<&'a str>,
    /// The part after `#`.
    pub fragment: Option<&'a str>,
}

/// Parses a URI reference; `None` if it has characters a URI cannot have.
pub fn uri_ref(s: &str) -> Option<UriRef<'_>> {
    let bytes = s.as_bytes();
    let allowed = |b: u8| b.is_ascii_alphanumeric() || b"-._~:/?#[]@!$&'()*+,;=%".contains(&b);
    let escapes = bytes.iter().enumerate().all(|(i, b)| {
        *b != b'%'
            || matches!(bytes.get(i + 1..i + 3), Some(h) if h.iter().all(u8::is_ascii_hexdigit))
    });
    if !bytes.iter().all(|b| allowed(*b)) || !escapes {
        return None;
    }
    let mut out = UriRef::default();
    let mut rest = s;
    if let Some((before, fragment)) = rest.split_once('#') {
        (rest, out.fragment) = (before, Some(fragment));
    }
    if let Some((before, query)) = rest.split_once('?') {
        (rest, out.query) = (before, Some(query));
    }
    if let Some((scheme, after)) = rest.split_once(':')
        && scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
    {
        (rest, out.scheme) = (after, Some(scheme));
    } else if rest
        .split('/')
        .next()
        .is_some_and(|first| first.contains(':'))
    {
        return None;
    }
    if let Some(after) = rest.strip_prefix("//") {
        let end = after.find('/').unwrap_or(after.len());
        out.authority = Some(&after[..end]);
        rest = &after[end..];
    }
    out.path = rest;
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_respect_quotes() {
        let all: Vec<_> = split_list(r#"a, "b, \" c" ,, d"#).collect();
        assert_eq!(all, ["a", r#""b, \" c""#, "", "d"]);
    }

    #[test]
    fn media_types() {
        let m = media_type("Text/HTML; charset=\"utf-8\"").unwrap();
        assert!(m.is("text", "html"));
        assert_eq!(m.param("Charset").as_deref(), Some("utf-8"));
        assert!(media_type("application/problem+json").unwrap().is_json());
        for bad in ["text", "text/", "te xt/a", "text/html; a = b"] {
            assert!(media_type(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn entity_tags() {
        assert!(entity_tag("W/\"a\"").unwrap().weak);
        for bad in ["a", "\"a", "w/\"a\"", "\"", "\"a b\""] {
            assert!(entity_tag(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn dates() {
        assert!(is_imf_fixdate("Sun, 06 Nov 1994 08:49:37 GMT"));
        assert!(!is_imf_fixdate("Sunday, 06-Nov-94 08:49:37 GMT"));
        assert!(http_date("Sun Nov  6 08:49:37 1994").is_some());
        assert!(!is_imf_fixdate("Mon, 06 Nov 1994 08:49:37 GMT"));
    }

    #[test]
    fn ranges() {
        assert_eq!(
            byte_ranges("bytes=0-1, -5"),
            Some(vec![ByteRange::From(0, Some(1)), ByteRange::Suffix(5)])
        );
        assert_eq!(byte_ranges("bytes=5-1"), None);
        assert_eq!(byte_ranges("lines=1-2"), None);
        assert_eq!(content_range("bytes 0-9/10").unwrap().complete, Some(10));
        assert!(content_range("bytes 0-10/10").is_none());
        assert!(content_range("bytes */10").unwrap().range.is_none());
        assert!(content_range("bytes */*").is_none());
        assert_eq!(digits("99999999999999999999"), None);
    }

    #[test]
    fn authentication() {
        let c =
            challenges(r#"Basic realm="a, b", Bearer realm="x", error="e", Negotiate"#).unwrap();
        assert_eq!(c.len(), 3);
        assert_eq!(c[1].params.len(), 2);
        assert_eq!(challenges("Negotiate YWJj==").unwrap().len(), 1);
        assert!(challenges("realm=\"a\"").is_none());
        assert!(challenges("").is_none());
    }

    #[test]
    fn product_lists() {
        let p = products("curl/8.1 (a (b)) lib").unwrap();
        assert_eq!(p, [("curl", Some("8.1")), ("lib", None)]);
        assert!(products("a/b/c").is_none());
        assert!(products("(only)").is_none());
    }

    #[test]
    fn uri_references() {
        let u = uri_ref("https://u@h:1/p?q#f").unwrap();
        assert_eq!((u.authority, u.path), (Some("u@h:1"), "/p"));
        assert_eq!(uri_ref("/a").unwrap().path, "/a");
        for bad in ["a b", "/%zz", "1:2"] {
            assert!(uri_ref(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn weights() {
        assert!(
            ["0", "1", "0.5", "1.000", "0."]
                .iter()
                .all(|q| is_qvalue(q))
        );
        assert!(
            ["0.1234", "1.1", "2", ".5", ""]
                .iter()
                .all(|q| !is_qvalue(q))
        );
    }
}
