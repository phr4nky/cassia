//! Requests and responses as rules see them.

use std::sync::Arc;
use std::time::SystemTime;

use bytes::Bytes;
use http::{HeaderName, HeaderValue, Method, Version};

/// Where an exchange comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    /// An API description. Header values and bodies are mostly unknown.
    Described,
    /// Sent over a connection by Cassia.
    Live,
    /// Answered by an application in this process, without a connection.
    InProcess,
    /// Read from recorded traffic.
    Recorded,
}

/// One header field line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    /// The field name.
    pub name: HeaderName,
    /// The value, or `None` if a description only declares the field.
    pub value: Option<HeaderValue>,
}

/// Header field lines in the order they were sent.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Headers(Vec<Header>);

impl Headers {
    /// No fields.
    pub const fn new() -> Self {
        Self(Vec::new())
    }

    /// Adds a field line.
    pub fn push(&mut self, name: HeaderName, value: HeaderValue) {
        self.0.push(Header {
            name,
            value: Some(value),
        });
    }

    /// Adds a field whose value is not known.
    pub fn declare(&mut self, name: HeaderName) {
        self.0.push(Header { name, value: None });
    }

    /// All field lines.
    pub fn iter(&self) -> std::slice::Iter<'_, Header> {
        self.0.iter()
    }

    /// The field lines, to change them.
    pub fn iter_mut(&mut self) -> std::slice::IterMut<'_, Header> {
        self.0.iter_mut()
    }

    /// Whether the field is present.
    pub fn has(&self, name: &HeaderName) -> bool {
        self.0.iter().any(|h| h.name == name)
    }

    /// Number of lines with this name.
    pub fn count(&self, name: &HeaderName) -> usize {
        self.0.iter().filter(|h| h.name == name).count()
    }

    /// The first known value that is visible text.
    pub fn get(&self, name: &HeaderName) -> Option<&str> {
        self.values(name).next()
    }

    /// All known values of a field that are visible text.
    pub fn values<'a, 'n>(
        &'a self,
        name: &'n HeaderName,
    ) -> impl Iterator<Item = &'a str> + use<'a, 'n> {
        self.0
            .iter()
            .filter(move |h| h.name == name)
            .filter_map(|h| h.value.as_ref()?.to_str().ok())
    }

    /// The members of a comma-separated list field, over all of its lines.
    pub fn list<'a, 'n>(
        &'a self,
        name: &'n HeaderName,
    ) -> impl Iterator<Item = &'a str> + use<'a, 'n> {
        self.values(name)
            .flat_map(crate::grammar::split_list)
            .filter(|m| !m.is_empty())
    }

    /// Whether a list field has this member, ignoring case.
    pub fn list_has(&self, name: &HeaderName, member: &str) -> bool {
        self.list(name).any(|m| m.eq_ignore_ascii_case(member))
    }

    /// Whether there are no fields.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Number of field lines.
    pub fn len(&self) -> usize {
        self.0.len()
    }
}

impl From<&http::HeaderMap> for Headers {
    fn from(map: &http::HeaderMap) -> Self {
        let line = |(name, value): (&HeaderName, &HeaderValue)| Header {
            name: name.clone(),
            value: Some(value.clone()),
        };
        Self(map.iter().map(line).collect())
    }
}

impl<'a> IntoIterator for &'a Headers {
    type Item = &'a Header;
    type IntoIter = std::slice::Iter<'a, Header>;
    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

/// What is known about the content of a message.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Body {
    /// Nothing is known.
    #[default]
    Unknown,
    /// There is no content.
    Empty,
    /// There is content of a known or unknown length.
    Some {
        /// Its size in bytes.
        len: Option<u64>,
        /// The bytes, if they were kept in full.
        bytes: Option<Bytes>,
    },
}

impl Body {
    /// A body whose bytes are known.
    pub fn from_bytes(bytes: Bytes) -> Self {
        if bytes.is_empty() {
            return Self::Empty;
        }
        Self::Some {
            len: Some(bytes.len() as u64),
            bytes: Some(bytes),
        }
    }

    /// Whether there certainly is content.
    pub fn is_present(&self) -> bool {
        matches!(self, Self::Some { .. })
    }

    /// Whether there certainly is no content.
    pub fn is_empty(&self) -> bool {
        matches!(self, Self::Empty)
    }

    /// The size, if known.
    pub fn len(&self) -> Option<u64> {
        match self {
            Self::Unknown => None,
            Self::Empty => Some(0),
            Self::Some { len, .. } => *len,
        }
    }

    /// The bytes, if they were kept.
    pub fn bytes(&self) -> Option<&Bytes> {
        match self {
            Self::Some { bytes, .. } => bytes.as_ref(),
            _ => None,
        }
    }
}

/// A request or a response without its first line.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Message {
    /// Header section.
    pub headers: Headers,
    /// Content after removing the transfer coding.
    pub body: Body,
    /// Trailer section.
    pub trailers: Headers,
}

/// A request with the response it got.
#[derive(Clone, Debug)]
pub struct Exchange {
    /// Where it comes from.
    pub origin: Origin,
    /// Whether it was secured by TLS, if known.
    pub secure: Option<bool>,
    /// Protocol version of the request, if known.
    pub request_version: Option<Version>,
    /// Protocol version of the response, if known.
    pub response_version: Option<Version>,
    /// Request method.
    pub method: Method,
    /// Path and query, `*`, or the authority for `CONNECT`.
    pub target: String,
    /// Host and port, if known.
    pub authority: Option<String>,
    /// The request.
    pub request: Message,
    /// Status code. It can be outside of the valid range in recordings.
    pub status: u16,
    /// The response.
    pub response: Message,
    /// Matching operation in the API description.
    pub operation: Option<u32>,
    /// The operation's path template.
    pub route: Option<Arc<str>>,
    /// When the response arrived.
    pub received: Option<SystemTime>,
    /// Position in the source, such as the number of a recorded entry.
    pub position: Option<u64>,
}

impl Exchange {
    /// An exchange without headers and with unknown content.
    pub fn new(origin: Origin, method: Method, target: impl Into<String>, status: u16) -> Self {
        Self {
            origin,
            secure: None,
            request_version: None,
            response_version: None,
            method,
            target: target.into(),
            authority: None,
            request: Message::default(),
            status,
            response: Message::default(),
            operation: None,
            route: None,
            received: None,
            position: None,
        }
    }

    /// The target without its query.
    pub fn path(&self) -> &str {
        self.target.split('?').next().unwrap_or_default()
    }

    /// Whether the status is in this class, e.g. `2` for successful.
    pub fn class(&self, class: u16) -> bool {
        self.status / 100 == class
    }

    /// Whether the exchange is only described, so values are mostly unknown.
    pub fn is_described(&self) -> bool {
        self.origin == Origin::Described
    }

    /// The messages whose sender is under test. Cassia itself wrote the
    /// request of a live exchange, so only the response counts there.
    pub fn sent(&self) -> impl Iterator<Item = (&'static str, &Message)> {
        let own_request = matches!(self.origin, Origin::Live | Origin::InProcess);
        let request = (!own_request).then_some(("request", &self.request));
        request.into_iter().chain([("response", &self.response)])
    }

    /// Method and route for reports: `GET /users/{id} → 200`.
    pub fn place(&self) -> String {
        let route = match &self.route {
            Some(route) => route.to_string(),
            None => generalize(self.path()),
        };
        // A description can speak of a whole class; see `CLASS`.
        match self.is_described() && self.status % 100 == CLASS {
            true => format!("{} {} → {}XX", self.method, route, self.status / 100),
            false => format!("{} {} → {}", self.method, route, self.status),
        }
    }
}

/// Last digits of the status that stands for a described class like `4XX`.
pub const CLASS: u16 = 99;

/// Replaces path segments that look like identifiers, so that findings on
/// `/users/1` and `/users/2` become one.
fn generalize(path: &str) -> String {
    let id = |s: &str| {
        let digits = s.bytes().filter(u8::is_ascii_digit).count();
        !s.is_empty()
            && (digits == s.len()
                || (s.len() >= 16
                    && digits > 0
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')))
    };
    let parts: Vec<&str> = path
        .split('/')
        .map(|s| if id(s) { "{id}" } else { s })
        .collect();
    parts.join("/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generalizes_identifiers() {
        assert_eq!(generalize("/users/42/posts"), "/users/{id}/posts");
        assert_eq!(
            generalize("/o/3f2504e0-4f89-41d3-9a0c-0305e82c3301"),
            "/o/{id}"
        );
        assert_eq!(generalize("/v1/health"), "/v1/health");
    }

    #[test]
    fn lists_span_lines() {
        let mut h = Headers::new();
        h.push(http::header::VARY, HeaderValue::from_static("a, , b"));
        h.push(http::header::VARY, HeaderValue::from_static("C"));
        let all: Vec<_> = h.list(&http::header::VARY).collect();
        assert_eq!(all, ["a", "b", "C"]);
        assert!(h.list_has(&http::header::VARY, "c"));
    }
}
