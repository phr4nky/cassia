//! Content, framing, connection and general fields.

use std::time::Duration;

use cassia_core::Exchange;
use cassia_core::grammar;
use cassia_core::rule::{ALL, ANALYZE, RuleDef, TEST, TRAFFIC};
use http::header::*;
use http::{HeaderName, Method, Version};

use super::syntax::needs;
use crate::{m, need, s};

/// Fields that must be read before the content and so cannot follow it.
const NOT_IN_TRAILERS: [HeaderName; 16] = [
    AUTHORIZATION,
    CACHE_CONTROL,
    CONNECTION,
    CONTENT_ENCODING,
    CONTENT_LENGTH,
    CONTENT_RANGE,
    CONTENT_TYPE,
    HOST,
    LOCATION,
    SET_COOKIE,
    TE,
    TRAILER,
    TRANSFER_ENCODING,
    VARY,
    WWW_AUTHENTICATE,
    PROXY_AUTHENTICATE,
];

/// Fields meant for every recipient.
const END_TO_END: [HeaderName; 12] = [
    AGE,
    ALLOW,
    CACHE_CONTROL,
    CONTENT_ENCODING,
    CONTENT_LENGTH,
    CONTENT_TYPE,
    DATE,
    ETAG,
    EXPIRES,
    HOST,
    LOCATION,
    VARY,
];

fn is_h1(version: Option<Version>) -> bool {
    matches!(version, Some(Version::HTTP_11 | Version::HTTP_10))
}

/// `Content-Length` of a response as a number.
fn length(x: &Exchange) -> Option<u64> {
    grammar::digits(x.response.headers.get(&CONTENT_LENGTH)?)
}

fn upgrade_listed(message: &cassia_core::Message) -> bool {
    !message.headers.has(&UPGRADE) || message.headers.list_has(&CONNECTION, "upgrade")
}

/// Key for comparing answers to requests that ask for the same thing.
pub fn same_resource(x: &Exchange) -> String {
    let accept = |name| x.request.headers.get(&name).unwrap_or_default().to_string();
    format!(
        "{} {} {} {} {}",
        x.authority.as_deref().unwrap_or_default(),
        x.target,
        accept(ACCEPT),
        accept(ACCEPT_ENCODING),
        accept(ACCEPT_LANGUAGE),
    )
}

pub fn rules() -> Vec<RuleDef> {
    vec![
        m("asterisk-target", "7.1", &["7.1#1"], "The target `*` is for OPTIONS and a bare authority is for CONNECT only.")
            .client()
            .modes(ANALYZE)
            .when(|x| x.target == "*" || x.method == Method::CONNECT)
            .check(|x| match x.target.as_str() {
                "*" => need(x.method == Method::OPTIONS, format!("{} was sent to `*`", x.method)),
                t => need(!t.starts_with('/'), "CONNECT was sent to a path"),
            })
            .good("OPTIONS * => 204")
            .bad("CONNECT /a => 400"),
        m("host-missing", "7.2", &["7.2#1"], "An HTTP/1.1 request needs a Host field.")
            .client()
            .modes(ANALYZE)
            .when(|x| x.request_version == Some(Version::HTTP_11) && !x.request.headers.is_empty())
            .check(|x| need(x.request.headers.has(&HOST), "Host is missing"))
            .good("GET / | Host: example.test => 200")
            .bad("GET / | Accept: */* => 200"),
        m("date-missing", "6.6.1", &["6.6.1#2"], "Responses with a 2xx, 3xx or 4xx status need a Date field if the server has a clock.")
            .modes(TRAFFIC)
            .wire()
            .class(2)
            .class(3)
            .class(4)
            .check(|x| needs(x, &DATE))
            .good("GET / => 200 | Date: Sun, 06 Nov 1994 08:49:37 GMT")
            .bad("GET / => 200"),
        s("date-wrong", "6.6.1", &["6.6.1#1"], "Date should be close to the time the message was made.")
            .modes(TRAFFIC)
            .wire()
            .on_response(&DATE)
            // An answer from a cache rightly has an old date.
            .when(|x| x.received.is_some() && !x.response.headers.has(&AGE))
            .check(|x| {
                let date = x.response.headers.get(&DATE).and_then(grammar::http_date);
                let (Some(date), Some(now)) = (date, x.received) else {
                    return Ok(());
                };
                let off = now.duration_since(date).unwrap_or_else(|e| e.duration());
                need(off < Duration::from_secs(600), "Date is more than ten minutes off")
            })
            .good("GET / => 200 @784111800 | Date: Sun, 06 Nov 1994 08:49:37 GMT")
            .bad("GET / => 200 @784211800 | Date: Sun, 06 Nov 1994 08:49:37 GMT"),
        m("trailer-forbidden", "6.5.1", &["6.5.1#1", "6.5.1#3"], "Fields that are needed before the content must not be sent as trailers.")
            .modes(TEST)
            .when(|x| !x.response.trailers.is_empty())
            .check(|x| {
                let bad = x.response.trailers.iter().find(|h| NOT_IN_TRAILERS.contains(&h.name));
                bad.map_or(Ok(()), |h| Err(format!("{} was sent as a trailer", h.name)))
            })
            .good("GET / => 200 | Trailer: X-Sum | ^X-Sum: 1 || a")
            .bad("GET / => 200 | Trailer: Content-Type | ^Content-Type: text/html || a"),
        s("trailer-not-announced", "6.6.2", &["6.6.2#1"], "Trailer fields should be announced in the Trailer field.")
            .modes(TEST)
            .when(|x| !x.response.trailers.is_empty())
            .check(|x| {
                let listed = |h: &&cassia_core::Header| !x.response.headers.list_has(&TRAILER, h.name.as_str());
                let bad = x.response.trailers.iter().find(listed);
                bad.map_or(Ok(()), |h| Err(format!("the trailer {} was not announced", h.name)))
            })
            .good("GET / => 200 | Trailer: X-Sum | ^X-Sum: 1 || a")
            .bad("GET / => 200 | ^X-Sum: 1 || a"),
        m("connection-end-to-end", "7.6.1", &["7.6.1#4"], "Connection must not list fields that are meant for every recipient.")
            .sender()
            .when(|x| x.sent().any(|(_, m)| m.headers.has(&CONNECTION)))
            .check(|x| {
                for (side, message) in x.sent() {
                    let bad = message.headers.list(&CONNECTION).find(|o| {
                        END_TO_END.iter().any(|n| n.as_str().eq_ignore_ascii_case(o))
                    });
                    if let Some(option) = bad {
                        return Err(format!("Connection of the {side} lists {option}"));
                    }
                }
                Ok(())
            })
            .good("GET / => 200 | Connection: close")
            .bad("GET / => 200 | Connection: close, Cache-Control"),
        m("upgrade-not-in-connection", "7.8", &["7.8#7", "7.6.1#1"], "Who sends Upgrade must also send `Connection: upgrade`.")
            .sender()
            .modes(TRAFFIC)
            .when(|x| {
                let h1 = is_h1(x.request_version) && is_h1(x.response_version);
                h1 && x.sent().any(|(_, m)| m.headers.has(&UPGRADE))
            })
            .check(|x| match x.sent().find(|(_, m)| !upgrade_listed(m)) {
                Some((side, _)) => Err(format!("Connection of the {side} does not list upgrade")),
                None => Ok(()),
            })
            .good("GET / => 426 | Upgrade: HTTP/2 | Connection: upgrade")
            .bad("GET / => 426 | Upgrade: HTTP/2"),
        m("te-not-in-connection", "10.1.4", &["10.1.4#1"], "Who sends TE must also send `Connection: TE`.")
            .client()
            .modes(ANALYZE)
            .on_request(&TE)
            .when(|x| is_h1(x.request_version))
            .check(|x| need(x.request.headers.list_has(&CONNECTION, "te"), "Connection does not list TE"))
            .good("GET / | TE: trailers | Connection: TE => 200")
            .bad("GET / | TE: trailers => 200"),
        s("content-type-missing", "8.3", &["8.3#1"], "Messages with content should have a Content-Type.")
            .sender()
            .modes(TRAFFIC)
            .when(|x| x.sent().any(|(_, m)| m.body.is_present()))
            .check(|x| {
                let bad = x.sent().find(|(_, m)| m.body.is_present() && !m.headers.has(&CONTENT_TYPE));
                bad.map_or(Ok(()), |(side, _)| Err(format!("the {side} has content but no Content-Type")))
            })
            .good("GET / => 200 | Content-Type: text/plain || a")
            .bad("GET / => 200 || a"),
        m("multipart-line-breaks", "8.3.3", &["8.3.3#1"], "Lines between the parts of multipart content must end with CRLF.")
            .sender()
            .modes(TRAFFIC)
            .when(|x| x.sent().any(|(_, m)| boundary(m).is_some() && m.body.bytes().is_some()))
            .check(|x| {
                for (side, message) in x.sent() {
                    let (Some(boundary), Some(body)) = (boundary(message), message.body.bytes()) else {
                        continue;
                    };
                    let mark = format!("\n--{boundary}");
                    let bare = body
                        .windows(mark.len())
                        .enumerate()
                        .any(|(i, w)| w == mark.as_bytes() && (i == 0 || body[i - 1] != b'\r'));
                    need(!bare, format!("a boundary in the {side} follows a bare line feed"))?;
                }
                Ok(())
            })
            .good("GET / => 200 | Content-Type: multipart/mixed; boundary=b || --b\\r\\n\\r\\na\\r\\n--b--\\r\\n")
            .bad("GET / => 200 | Content-Type: multipart/mixed; boundary=b || --b\\n\\na\\n--b--\\n"),
        m("content-encoding-missing", "8.4", &["8.4#1"], "Compressed content needs a Content-Encoding.")
            .modes(TRAFFIC)
            .when(|x| x.response.body.bytes().is_some_and(|b| b.starts_with(&[0x1f, 0x8b, 8])))
            .check(|x| {
                let media = x.response.headers.get(&CONTENT_TYPE).and_then(grammar::media_type);
                // A file that is itself an archive is not encoded.
                let text = media.is_some_and(|m| m.is_json() || m.main.eq_ignore_ascii_case("text"));
                need(!text || x.response.headers.has(&CONTENT_ENCODING), "the content is gzip data sent as text")
            })
            .good("GET / => 200 | Content-Type: application/gzip || \\x1f\\x8b\\x08")
            .bad("GET / => 200 | Content-Type: text/html || \\x1f\\x8b\\x08"),
        s("identity-encoding", "8.4", &["8.4#2"], "Content-Encoding should not contain `identity`.")
            .sender()
            .modes(ALL)
            .when(|x| x.sent().any(|(_, m)| m.headers.has(&CONTENT_ENCODING)))
            .check(|x| {
                let bad = x.sent().find(|(_, m)| m.headers.list_has(&CONTENT_ENCODING, "identity"));
                bad.map_or(Ok(()), |(side, _)| Err(format!("Content-Encoding of the {side} has `identity`")))
            })
            .good("GET / => 200 | Content-Encoding: gzip")
            .bad("GET / => 200 | Content-Encoding: identity"),
        s("request-length-missing", "8.6", &["8.6#1"], "POST, PUT and PATCH requests should have a Content-Length unless they are chunked.")
            .client()
            .modes(ANALYZE)
            .methods(&["POST", "PUT", "PATCH"])
            .when(|x| is_h1(x.request_version) && x.request.body.is_present() && !x.request.headers.is_empty())
            .check(|x| {
                let h = &x.request.headers;
                need(h.has(&CONTENT_LENGTH) || h.has(&TRANSFER_ENCODING), "Content-Length is missing")
            })
            .good("POST / | Content-Length: 1 || a => 204")
            .bad("POST / | Content-Type: text/plain || a => 204"),
        s("request-length-needless", "8.6", &["8.6#2"], "Requests without content should not have a Content-Length if their method expects none.")
            .client()
            .modes(ANALYZE)
            .methods(&["GET", "HEAD", "DELETE", "OPTIONS", "TRACE", "CONNECT"])
            .when(|x| x.request.body.is_empty())
            .check(|x| need(!x.request.headers.has(&CONTENT_LENGTH), "Content-Length was sent without content"))
            .good("GET / => 200")
            .bad("GET / | Content-Length: 0 => 200"),
        m("head-length", "8.6", &["8.6#3", "8.6#4"], "Content-Length of a HEAD or 304 response must be the one of the GET response.")
            .wire()
            .modes(TRAFFIC)
            .compare(
                |x| {
                    let full = x.method == Method::GET && x.status == 200;
                    let short = (x.method == Method::HEAD && x.status == 200) || (x.method == Method::GET && x.status == 304);
                    let kind = if full { "full" } else if short { "short" } else { return None };
                    // Without the field the size of the content tells it, but
                    // only as long as nothing is compressed.
                    let plain = full && !x.response.headers.has(&CONTENT_ENCODING);
                    let length = length(x).or(if plain { x.response.body.len() } else { None })?;
                    Some((same_resource(x), vec![kind.into(), length.to_string()]))
                },
                |all| {
                    let full: Vec<_> = all.iter().filter(|s| s.data[0] == "full").map(|s| &s.data[1]).collect();
                    // If the content changes between requests nothing can be said.
                    let Some(first) = full.first().filter(|f| full.iter().all(|o| o == *f)) else {
                        return Ok(());
                    };
                    match all.iter().find(|s| s.data[0] == "short" && s.data[1] != **first) {
                        Some(s) => Err(format!("Content-Length does not match the GET response for {} {}", s.method, s.status)),
                        None => Ok(()),
                    }
                },
            )
            .good("GET /a => 200 | Content-Type: a/b || abc && HEAD /a => 200 | Content-Length: 3")
            .bad("GET /a => 200 | Content-Type: a/b || abc && HEAD /a => 200 | Content-Length: 0"),
        m("length-without-content", "8.6", &["8.6#5"], "Responses with a 1xx or 204 status must not have a Content-Length.")
            .wire()
            .class(1)
            .status(&[204])
            .check(|x| need(!x.response.headers.has(&CONTENT_LENGTH), "Content-Length was sent"))
            .good("DELETE /a => 204")
            .bad("DELETE /a => 204 | Content-Length: 0"),
        m("length-wrong", "8.6", &["8.6#9"], "Content-Length must be the size of the content.")
            .modes(TRAFFIC)
            .wire()
            .on_response(&CONTENT_LENGTH)
            .when(|x| {
                let plain = !x.response.headers.has(&CONTENT_ENCODING) && !x.response.headers.has(&TRANSFER_ENCODING);
                // HEAD and 304 responses give the size of another response.
                plain && x.method != Method::HEAD && !matches!(x.status, 304 | 204) && x.response.body.len().is_some() && length(x).is_some()
            })
            .check(|x| {
                let (said, is) = (length(x).unwrap_or(0), x.response.body.len().unwrap_or(0));
                need(said == is, format!("Content-Length is {said}, but the content has {is} bytes"))
            })
            .good("GET / => 200 | Content-Type: a/b | Content-Length: 2 || ab")
            .bad("GET / => 200 | Content-Type: a/b | Content-Length: 5 || ab"),
        m("last-modified-in-future", "8.8.2.1", &["8.8.2.1#3", "8.8.2.1#4"], "Last-Modified must not be later than Date.")
            .modes(TRAFFIC)
            .on_response(&LAST_MODIFIED)
            .when(|x| x.response.headers.has(&DATE))
            .check(|x| {
                let time = |name| x.response.headers.get(&name).and_then(grammar::http_date);
                match (time(LAST_MODIFIED), time(DATE)) {
                    (Some(modified), Some(date)) => need(modified <= date, "Last-Modified is later than Date"),
                    _ => Ok(()),
                }
            })
            .good("GET / => 200 | Date: Sun, 06 Nov 1994 08:49:37 GMT | Last-Modified: Sun, 06 Nov 1994 08:49:37 GMT")
            .bad("GET / => 200 | Date: Sun, 06 Nov 1994 08:49:37 GMT | Last-Modified: Mon, 07 Nov 1994 08:49:37 GMT"),
        m("expect-without-content", "10.1.1", &["10.1.1#1"], "`Expect: 100-continue` must not be sent without content.")
            .client()
            .modes(ANALYZE)
            .on_request(&EXPECT)
            .when(|x| x.request.headers.list_has(&EXPECT, "100-continue"))
            .check(|x| need(!x.request.body.is_empty(), "the request has no content"))
            .good("POST / | Expect: 100-continue | Content-Length: 1 || a => 204")
            .bad("GET / | Expect: 100-continue => 200"),
        m("referer-parts", "10.1.3", &["10.1.3#1"], "Referer must not contain a fragment or user information.")
            .client()
            .on_request(&REFERER)
            .check(|x| {
                let uri = x.request.headers.get(&REFERER).and_then(grammar::uri_ref);
                let bad = uri.is_some_and(|u| u.fragment.is_some() || u.authority.is_some_and(|a| a.contains('@')));
                need(!bad, "Referer has a fragment or user information")
            })
            .good("GET / | Referer: http://example.test/a => 200")
            .bad("GET / | Referer: http://example.test/a#b => 200"),
        m("referer-downgrade", "10.1.3", &["10.1.3#4"], "Requests without TLS must not say that they come from a secure page.")
            .client()
            .modes(ANALYZE)
            .on_request(&REFERER)
            .when(|x| x.secure == Some(false))
            .check(|x| {
                let secure = x.request.headers.get(&REFERER).is_some_and(|r| r.to_ascii_lowercase().starts_with("https:"));
                need(!secure, "Referer is an https URL")
            })
            .good("GET / | Referer: http://a.test/ => 200")
            .bad("GET / | Referer: https://a.test/ => 200"),
        s("user-agent-missing", "10.1.5", &["10.1.5#1"], "Requests should have a User-Agent.")
            .client()
            .modes(ANALYZE)
            .when(|x| !x.request.headers.is_empty())
            .check(|x| need(x.request.headers.has(&USER_AGENT), "User-Agent is missing"))
            .good("GET / | User-Agent: demo/1 => 200")
            .bad("GET / | Accept: */* => 200"),
        s("server-details", "10.2.4", &["10.2.4#1", "10.2.4#2"], "Server should not reveal needless details.")
            .on_response(&SERVER)
            .when(|x| x.response.headers.get(&SERVER).is_some())
            .check(|x| {
                let value = x.response.headers.get(&SERVER).unwrap_or_default();
                let products = grammar::products(value).unwrap_or_default();
                let exact = products.iter().any(|(_, v)| v.is_some_and(|v| v.matches('.').count() >= 2));
                need(!exact && products.len() <= 2, format!("`Server: {value}` gives exact versions or many components"))
            })
            .good("GET / => 200 | Server: demo/2")
            .bad("GET / => 200 | Server: demo/2.4.57 lib/1.1.1 mod/3.2"),
    ]
}

/// The boundary of multipart content.
pub fn boundary(message: &cassia_core::Message) -> Option<String> {
    let media = message
        .headers
        .get(&CONTENT_TYPE)
        .and_then(grammar::media_type)?;
    media
        .main
        .eq_ignore_ascii_case("multipart")
        .then(|| media.param("boundary"))?
}
