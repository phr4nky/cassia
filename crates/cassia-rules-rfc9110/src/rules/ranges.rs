//! Range requests.

use cassia_core::grammar::{self, ByteRange, byte_ranges, content_range, media_type};
use cassia_core::rule::{RuleDef, TRAFFIC};
use cassia_core::{Exchange, Message};
use http::HeaderName;
use http::header::*;

use super::conditions::like_200;
use super::messages::boundary;
use crate::{m, need, s};

fn requested(x: &Exchange) -> Option<Vec<ByteRange>> {
    byte_ranges(x.request.headers.get(&RANGE)?)
}

fn is_multipart(message: &Message) -> bool {
    let media = message.headers.get(&CONTENT_TYPE).and_then(media_type);
    media.is_some_and(|m| m.is("multipart", "byteranges"))
}

/// The header sections of the parts of multipart content.
fn part_headers(message: &Message) -> Option<Vec<String>> {
    let mark = format!("--{}", boundary(message)?);
    let body = String::from_utf8_lossy(message.body.bytes()?).into_owned();
    let parts = body
        .split(&mark)
        .skip(1)
        .take_while(|p| !p.starts_with("--"));
    let head = |p: &str| p.split("\r\n\r\n").next().unwrap_or_default().to_string();
    Some(parts.map(head).collect())
}

fn part_range(head: &str) -> Option<grammar::ContentRange> {
    let line = head.lines().find_map(|l| {
        let (name, value) = l.split_once(':')?;
        name.eq_ignore_ascii_case("content-range").then_some(value)
    })?;
    content_range(grammar::trim(line))
}

/// Whether the ranges overlap.
fn overlap(ranges: &[ByteRange]) -> bool {
    let mut spans: Vec<(u64, u64)> = ranges
        .iter()
        .filter_map(|r| match r {
            ByteRange::From(first, last) => Some((*first, last.unwrap_or(u64::MAX))),
            ByteRange::Suffix(_) => None,
        })
        .collect();
    spans.sort_unstable();
    spans.windows(2).any(|w| w[1].0 <= w[0].1)
}

const PLAIN: [HeaderName; 4] = [
    CONTENT_ENCODING,
    CONTENT_LANGUAGE,
    CONTENT_TYPE,
    LAST_MODIFIED,
];
const REPEATED: [HeaderName; 6] = [CACHE_CONTROL, CONTENT_LOCATION, DATE, ETAG, EXPIRES, VARY];

const TWO_PARTS: &str = "Content-Type: multipart/byteranges; boundary=b || --b\\r\\nContent-Range: bytes 0-0/9\\r\\n\\r\\na\\r\\n--b\\r\\nContent-Range: bytes 4-4/9\\r\\n\\r\\ne\\r\\n--b--\\r\\n";

pub fn rules() -> Vec<RuleDef> {
    let two = format!("GET / | Range: bytes=0-0, 4-4 => 206 | {TWO_PARTS}");
    vec![
        m("partial-method", "14.2", &["14.2#1", "13.1.5#2"], "206 is only for GET requests with a Range.")
            .status(&[206])
            .check(|x| {
                need(x.method == "GET", format!("{} was answered with 206", x.method))?;
                need(x.is_described() || x.request.headers.has(&RANGE), "the request has no Range")
            })
            .good("GET / | Range: bytes=0-0 => 206 | Content-Range: bytes 0-0/3 || a")
            .bad("POST / | Range: bytes=0-0 => 206 | Content-Range: bytes 0-0/3 || a"),
        m("unknown-range-unit", "14.2", &["14.2#2"], "A Range with an unknown unit must be ignored.")
            .modes(TRAFFIC)
            .on_request(&RANGE)
            .when(|x| {
                let unit = x.request.headers.get(&RANGE).and_then(|r| r.split_once('=')).map(|(u, _)| u);
                let known = |u: &str| u.eq_ignore_ascii_case("bytes") || x.response.headers.list_has(&ACCEPT_RANGES, u);
                unit.is_some_and(|u| !known(u))
            })
            .check(|x| need(!matches!(x.status, 206 | 416), format!("the answer is {}", x.status)))
            .good("GET / | Range: lines=1-2 => 200")
            .bad("GET / | Range: lines=1-2 => 416 | Content-Range: bytes */3"),
        s("ranges-overlap", "14.2", &["14.2#3"], "Requested ranges should not overlap.")
            .client()
            .on_request(&RANGE)
            .when(|x| requested(x).is_some())
            .check(|x| need(!requested(x).is_some_and(|r| overlap(&r)), "ranges overlap"))
            .good("GET / | Range: bytes=0-1, 4-5 => 200")
            .bad("GET / | Range: bytes=0-5, 4-9 => 200"),
        s("ranges-order", "14.2", &["14.2#4"], "Requested ranges should be in ascending order.")
            .client()
            .on_request(&RANGE)
            .when(|x| requested(x).is_some())
            .check(|x| {
                let first = |r: &ByteRange| match r {
                    ByteRange::From(first, _) => *first,
                    ByteRange::Suffix(_) => u64::MAX,
                };
                let sorted = requested(x).is_none_or(|r| r.is_sorted_by_key(first));
                need(sorted, "ranges are not in ascending order")
            })
            .good("GET / | Range: bytes=0-1, 4-5 => 200")
            .bad("GET / | Range: bytes=4-5, 0-1 => 200"),
        s("range-ignored", "14.2", &["14.2#5", "13.1.5#8"], "A server that supports ranges should answer a satisfiable one with 206.")
            .modes(TRAFFIC)
            .methods(&["GET"])
            .status(&[200])
            .on_request(&RANGE)
            .when(|x| satisfiable(x) == Some(true))
            .check(|_| Err("the server accepts ranges, but the answer is 200 instead of 206".into()))
            .good("GET / | Range: bytes=0-0 => 206 | Accept-Ranges: bytes | Content-Range: bytes 0-0/3 || a")
            .bad("GET / | Range: bytes=0-0 => 200 | Accept-Ranges: bytes | Content-Type: a/b || abc"),
        s("range-not-satisfiable", "14.2", &["14.2#6"], "A server that supports ranges should answer an unsatisfiable one with 416.")
            .modes(TRAFFIC)
            .methods(&["GET"])
            .status(&[200])
            .on_request(&RANGE)
            .when(|x| satisfiable(x) == Some(false))
            .check(|_| Err("the range is outside of the content, but the answer is 200 instead of 416".into()))
            .good("GET / | Range: bytes=9- => 416 | Accept-Ranges: bytes | Content-Range: bytes */3")
            .bad("GET / | Range: bytes=9- => 200 | Accept-Ranges: bytes | Content-Type: a/b || abc"),
        s("content-range-length", "14.4", &["14.4#4"], "Content-Range should contain the complete length.")
            .status(&[206])
            .on_response(&CONTENT_RANGE)
            .when(|x| x.response.headers.get(&CONTENT_RANGE).and_then(content_range).is_some())
            .check(|x| {
                let range = x.response.headers.get(&CONTENT_RANGE).and_then(content_range);
                need(range.is_some_and(|r| r.complete.is_some()), "the complete length is `*`")
            })
            .good("GET / | Range: bytes=0-0 => 206 | Content-Range: bytes 0-0/3 || a")
            .bad("GET / | Range: bytes=0-0 => 206 | Content-Range: bytes 0-0/* || a"),
        s("unsatisfied-range", "15.5.17", &["14.4#6", "15.5.17#1"], "A 416 response should give the current length in Content-Range.")
            .status(&[416])
            .check(|x| {
                need(x.response.headers.has(&CONTENT_RANGE), "Content-Range is missing")?;
                let value = x.response.headers.get(&CONTENT_RANGE);
                need(value.is_none_or(|v| v.contains("*/")), "Content-Range does not have the form `bytes */length`")
            })
            .good("GET / | Range: bytes=9- => 416 | Content-Range: bytes */3")
            .bad("GET / | Range: bytes=9- => 416"),
        m("partial-without-range", "15.3.7.1", &["15.3.7.1#1"], "A 206 response with one part needs a Content-Range that fits its content.")
            .status(&[206])
            .when(|x| !is_multipart(&x.response))
            .check(|x| {
                need(x.response.headers.has(&CONTENT_RANGE), "Content-Range is missing")?;
                let range = x.response.headers.get(&CONTENT_RANGE).and_then(content_range).and_then(|r| r.range);
                let (Some((first, last)), Some(len)) = (range, x.response.body.len()) else {
                    return Ok(());
                };
                let size = last - first + 1;
                need(x.is_described() || len == size, format!("Content-Range covers {size} bytes, but the content has {len}"))
            })
            .good("GET / | Range: bytes=0-0 => 206 | Content-Range: bytes 0-0/3 || a")
            .bad("GET / | Range: bytes=0-0 => 206 || a")
            .bad("GET / | Range: bytes=0-0 => 206 || abc"),
        m("multipart-boundary", "15.3.7.2", &["15.3.7.2#1"], "A 206 response with several parts needs a Content-Type with a boundary.")
            .modes(TRAFFIC)
            .status(&[206])
            .when(|x| is_multipart(&x.response))
            .check(|x| need(boundary(&x.response).is_some(), "the boundary is missing"))
            .good(&two)
            .bad("GET / | Range: bytes=0-0, 4-4 => 206 | Content-Type: multipart/byteranges || --b--"),
        m("multipart-content-range", "15.3.7.2", &["15.3.7.2#2"], "A 206 response with several parts must not have a Content-Range itself.")
            .modes(TRAFFIC)
            .status(&[206])
            .when(|x| is_multipart(&x.response))
            .check(|x| need(!x.response.headers.has(&CONTENT_RANGE), "Content-Range was sent"))
            .good(&two)
            .bad(&format!("GET / | Range: bytes=0-0, 4-4 => 206 | Content-Range: bytes 0-4/9 | {TWO_PARTS}")),
        m("multipart-part-range", "15.3.7.2", &["15.3.7.2#3"], "Each part of a 206 response needs a Content-Range.")
            .modes(TRAFFIC)
            .status(&[206])
            .when(|x| is_multipart(&x.response) && part_headers(&x.response).is_some())
            .check(|x| {
                let parts = part_headers(&x.response).unwrap_or_default();
                need(parts.iter().all(|p| part_range(p).is_some()), "a part has no valid Content-Range")
            })
            .good(&two)
            .bad("GET / | Range: bytes=0-0, 4-4 => 206 | Content-Type: multipart/byteranges; boundary=b || --b\\r\\n\\r\\na\\r\\n--b--\\r\\n"),
        m("multipart-for-one-range", "15.3.7.2", &["15.3.7.2#5"], "A request for one range must not be answered with several parts.")
            .modes(TRAFFIC)
            .status(&[206])
            .on_request(&RANGE)
            .when(|x| is_multipart(&x.response))
            .check(|x| need(requested(x).is_none_or(|r| r.len() > 1), "one range was requested, but the content is multipart"))
            .good(&two)
            .bad(&format!("GET / | Range: bytes=0-0 => 206 | {TWO_PARTS}")),
        s("multipart-order", "15.3.7.2", &["15.3.7.2#7"], "Parts should be sent in the order in which they were requested.")
            .modes(TRAFFIC)
            .status(&[206])
            .on_request(&RANGE)
            .when(|x| is_multipart(&x.response) && part_headers(&x.response).is_some())
            .check(|x| {
                let wanted = requested(x).unwrap_or_default();
                let position = |head: &String| {
                    let first = part_range(head)?.range?.0;
                    wanted.iter().position(|r| matches!(r, ByteRange::From(f, _) if *f == first))
                };
                let order: Vec<usize> = part_headers(&x.response).unwrap_or_default().iter().filter_map(position).collect();
                need(order.is_sorted(), "the parts are in another order")
            })
            .good(&two)
            .bad(&format!("GET / | Range: bytes=4-4, 0-0 => 206 | {TWO_PARTS}")),
        like_200(
            m("partial-fields", "15.3.7", &["15.3.7#2"], "A 206 response must have the caching fields of the 200 response."),
            206,
            &REPEATED,
            |_| true,
        )
        .good("GET /a => 200 | ETag: \"a\" && GET /a | Range: bytes=0-0 => 206 | ETag: \"a\" | Content-Range: bytes 0-0/3 || a")
        .bad("GET /a => 200 | ETag: \"a\" && GET /a | Range: bytes=0-0 => 206 | Content-Range: bytes 0-0/3 || a"),
        like_200(
            m("partial-representation-fields", "15.3.7", &["15.3.7#4"], "A 206 response must describe its content like the 200 response, unless there was an If-Range."),
            206,
            &PLAIN,
            |x| !x.request.headers.has(&IF_RANGE),
        )
        .good("GET /a => 200 | Content-Language: de && GET /a | Range: bytes=0-0 => 206 | Content-Language: de | Content-Range: bytes 0-0/3 || a")
        .bad("GET /a => 200 | Content-Language: de && GET /a | Range: bytes=0-0 => 206 | Content-Range: bytes 0-0/3 || a"),
        s("partial-needless-fields", "15.3.7", &["15.3.7#3"], "A 206 response to a request with If-Range should not repeat what the client knows.")
            .modes(TRAFFIC)
            .status(&[206])
            .on_request(&IF_RANGE)
            .when(|x| !is_multipart(&x.response))
            .check(|x| {
                let found = PLAIN.iter().find(|n| x.response.headers.has(n));
                found.map_or(Ok(()), |n| Err(format!("{n} was sent")))
            })
            .good("GET / | If-Range: \"a\" | Range: bytes=0-0 => 206 | ETag: \"a\" | Content-Range: bytes 0-0/3 || a")
            .bad("GET / | If-Range: \"a\" | Range: bytes=0-0 => 206 | ETag: \"a\" | Content-Language: de | Content-Range: bytes 0-0/3 || a"),
    ]
}

/// Whether the requested ranges fit the content of a 200 response; `None` if
/// the server does not support ranges or it cannot be told.
fn satisfiable(x: &Exchange) -> Option<bool> {
    if !x.response.headers.list_has(&ACCEPT_RANGES, "bytes") || x.request.headers.has(&IF_RANGE) {
        return None;
    }
    let len = x.response.body.len()?;
    let fits = |r: &ByteRange| match r {
        ByteRange::From(first, _) => *first < len,
        ByteRange::Suffix(n) => *n > 0 && len > 0,
    };
    Some(requested(x)?.iter().any(fits))
}
