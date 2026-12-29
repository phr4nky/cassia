//! Conditional requests.

use std::time::SystemTime;

use cassia_core::Exchange;
use cassia_core::grammar::{EntityTag, entity_tag, http_date};
use cassia_core::rule::{ANALYZE, RuleDef, TRAFFIC};
use http::HeaderName;
use http::header::*;

use super::messages::same_resource;
use crate::{m, need, s};

fn time(x: &Exchange, request: bool, name: &HeaderName) -> Option<SystemTime> {
    let message = if request { &x.request } else { &x.response };
    http_date(message.headers.get(name)?)
}

fn response_tag(x: &Exchange) -> Option<EntityTag<'_>> {
    entity_tag(x.response.headers.get(&ETAG)?)
}

/// Whether one of the entity tags in a request field matches the response's.
fn tag_matches(x: &Exchange, name: &HeaderName, strong: bool) -> Option<bool> {
    let current = response_tag(x)?;
    let hit = x.request.headers.list(name).any(|m| {
        m == "*"
            || entity_tag(m).is_some_and(|t| {
                t.opaque == current.opaque && !(strong && (t.weak || current.weak))
            })
    });
    Some(hit)
}

/// Fields a 304 or 206 response must repeat.
const REPEATED: [HeaderName; 6] = [CACHE_CONTROL, CONTENT_LOCATION, DATE, ETAG, EXPIRES, VARY];

/// A rule that compares the fields of a 200 with those of a shorter response.
pub fn like_200(
    rule: RuleDef,
    status: u16,
    names: &'static [HeaderName],
    fits: fn(&Exchange) -> bool,
) -> RuleDef {
    rule.methods(&["GET"]).modes(TRAFFIC).compare(
        move |x| {
            let one = x.status == 200 || (x.status == status && fits(x));
            let names = names.iter().filter(|n| x.response.headers.has(n));
            one.then(|| (same_resource(x), names.map(|n| n.to_string()).collect()))
        },
        move |all| {
            let full: Vec<_> = all.iter().filter(|s| s.status == 200).collect();
            let (Some(first), Some(short)) =
                (full.first(), all.iter().find(|s| s.status == status))
            else {
                return Ok(());
            };
            let missing: Vec<&str> = first
                .data
                .iter()
                .filter(|n| full.iter().all(|f| f.data.contains(n)) && !short.data.contains(n))
                .map(String::as_str)
                .collect();
            need(
                missing.is_empty(),
                format!(
                    "the {status} response lacks {}, which the 200 response has",
                    missing.join(", ")
                ),
            )
        },
    )
}

pub fn rules() -> Vec<RuleDef> {
    const READ: &[&str] = &["GET", "HEAD"];
    const D: &str = "Sun, 06 Nov 1994 08:49:37 GMT";
    const LATER: &str = "Mon, 07 Nov 1994 08:49:37 GMT";
    vec![
        m("if-match-ignored", "13.1.1", &["13.1.1#1", "13.1.1#2", "13.1.1#3"], "If no entity tag in If-Match matches, the method must not be performed.")
            .modes(TRAFFIC)
            .methods(READ)
            .status(&[200])
            .on_request(&IF_MATCH)
            .when(|x| response_tag(x).is_some())
            .check(|x| need(tag_matches(x, &IF_MATCH, true) != Some(false), "the entity tag does not match, but the answer is 200 instead of 412"))
            .good("GET / | If-Match: \"a\" => 200 | ETag: \"a\"")
            .bad("GET / | If-Match: \"a\" => 200 | ETag: \"b\""),
        m("if-none-match-ignored", "13.1.2", &["13.1.2#1", "13.1.2#3", "13.1.2#4", "13.1.2#5"], "If an entity tag in If-None-Match matches, GET and HEAD must be answered with 304.")
            .modes(TRAFFIC)
            .methods(READ)
            .status(&[200])
            .on_request(&IF_NONE_MATCH)
            .when(|x| response_tag(x).is_some())
            .check(|x| need(tag_matches(x, &IF_NONE_MATCH, false) != Some(true), "the entity tag matches, but the answer is 200 instead of 304"))
            .good("GET / | If-None-Match: \"a\" => 200 | ETag: \"b\"")
            .bad("GET / | If-None-Match: \"a\" => 200 | ETag: W/\"a\""),
        m("if-modified-since-over-tag", "13.1.3", &["13.1.3#1"], "If-Modified-Since must be ignored if there is an If-None-Match.")
            .modes(TRAFFIC)
            .methods(READ)
            .status(&[304])
            .on_request(&IF_MODIFIED_SINCE)
            .when(|x| x.request.headers.has(&IF_NONE_MATCH) && response_tag(x).is_some())
            .check(|x| need(tag_matches(x, &IF_NONE_MATCH, false) != Some(false), "the entity tag does not match, but the answer is 304"))
            .good(&format!("GET / | If-None-Match: \"a\" | If-Modified-Since: {D} => 304 | ETag: \"a\""))
            .bad(&format!("GET / | If-None-Match: \"a\" | If-Modified-Since: {D} => 304 | ETag: \"b\"")),
        m("if-modified-since-invalid", "13.1.3", &["13.1.3#2"], "If-Modified-Since must be ignored if it is not a date or the method is not GET or HEAD.")
            .modes(TRAFFIC)
            .on_request(&IF_MODIFIED_SINCE)
            .when(|x| {
                let read = READ.iter().any(|m| x.method == **m);
                !x.request.headers.has(&IF_NONE_MATCH) && (!read || time(x, true, &IF_MODIFIED_SINCE).is_none())
            })
            .check(|x| need(x.status != 304, "the answer is 304"))
            .good("GET / | If-Modified-Since: yesterday => 200")
            .bad("GET / | If-Modified-Since: yesterday => 304"),
        s("if-modified-since-ignored", "13.1.3", &["13.1.3#5", "13.1.3#6", "13.1.3#7"], "If nothing changed since If-Modified-Since, GET and HEAD should be answered with 304.")
            .modes(TRAFFIC)
            .methods(READ)
            .status(&[200])
            .on_request(&IF_MODIFIED_SINCE)
            .when(|x| !x.request.headers.has(&IF_NONE_MATCH) && time(x, true, &IF_MODIFIED_SINCE).is_some() && time(x, false, &LAST_MODIFIED).is_some())
            .check(|x| need(time(x, false, &LAST_MODIFIED) > time(x, true, &IF_MODIFIED_SINCE), "nothing changed, but the answer is 200 instead of 304"))
            .good(&format!("GET / | If-Modified-Since: {D} => 200 | Last-Modified: {LATER}"))
            .bad(&format!("GET / | If-Modified-Since: {D} => 200 | Last-Modified: {D}")),
        m("if-unmodified-since-invalid", "13.1.4", &["13.1.4#2"], "If-Unmodified-Since must be ignored if it is not a date.")
            .modes(TRAFFIC)
            .on_request(&IF_UNMODIFIED_SINCE)
            .when(|x| {
                let others = [IF_MATCH, IF_NONE_MATCH].iter().any(|n| x.request.headers.has(n));
                !others && time(x, true, &IF_UNMODIFIED_SINCE).is_none()
            })
            .check(|x| need(x.status != 412, "the answer is 412"))
            .good("GET / | If-Unmodified-Since: yesterday => 200")
            .bad("GET / | If-Unmodified-Since: yesterday => 412"),
        m("if-unmodified-since-ignored", "13.1.4", &["13.1.4#5", "13.1.4#6"], "If something changed since If-Unmodified-Since, the method must not be performed.")
            .modes(TRAFFIC)
            .methods(READ)
            .status(&[200])
            .on_request(&IF_UNMODIFIED_SINCE)
            .when(|x| !x.request.headers.has(&IF_MATCH) && time(x, true, &IF_UNMODIFIED_SINCE).is_some() && time(x, false, &LAST_MODIFIED).is_some())
            .check(|x| need(time(x, false, &LAST_MODIFIED) <= time(x, true, &IF_UNMODIFIED_SINCE), "there was a change, but the answer is 200 instead of 412"))
            .good(&format!("GET / | If-Unmodified-Since: {D} => 200 | Last-Modified: {D}"))
            .bad(&format!("GET / | If-Unmodified-Since: {D} => 200 | Last-Modified: {LATER}")),
        m("condition-without-effect", "13.2.1", &["13.2.1#5"], "Conditions must be ignored for CONNECT, OPTIONS and TRACE.")
            .modes(TRAFFIC)
            .methods(&["CONNECT", "OPTIONS", "TRACE"])
            .when(|x| [IF_MATCH, IF_NONE_MATCH, IF_MODIFIED_SINCE, IF_UNMODIFIED_SINCE].iter().any(|n| x.request.headers.has(n)))
            .check(|x| need(!matches!(x.status, 304 | 412), format!("the answer is {}", x.status)))
            .good("OPTIONS / | If-None-Match: * => 204 | Allow: GET")
            .bad("OPTIONS / | If-None-Match: * => 412"),
        m("if-range-without-range", "13.1.5", &["13.1.5#1"], "If-Range must not be sent without Range.")
            .client()
            .on_request(&IF_RANGE)
            .check(|x| need(x.request.headers.has(&RANGE), "Range is missing"))
            .good("GET / | If-Range: \"a\" | Range: bytes=0-1 => 200")
            .bad("GET / | If-Range: \"a\" => 200"),
        m("if-range-weak", "13.1.5", &["13.1.5#4"], "If-Range must not have a weak entity tag.")
            .client()
            .on_request(&IF_RANGE)
            .check(|x| {
                let weak = x.request.headers.get(&IF_RANGE).and_then(entity_tag).is_some_and(|t| t.weak);
                need(!weak, "the entity tag is weak")
            })
            .good("GET / | If-Range: \"a\" | Range: bytes=0-1 => 200")
            .bad("GET / | If-Range: W/\"a\" | Range: bytes=0-1 => 200"),
        m("if-range-ignored", "13.1.5", &["13.1.5#6", "13.1.5#7"], "If If-Range does not match, the whole representation must be sent.")
            .modes(TRAFFIC)
            .status(&[206])
            .on_request(&IF_RANGE)
            .when(|x| x.request.headers.get(&IF_RANGE).and_then(entity_tag).is_some() && response_tag(x).is_some())
            .check(|x| need(tag_matches(x, &IF_RANGE, true) == Some(true), "the entity tag does not match, but the answer is 206"))
            .good("GET / | If-Range: \"a\" | Range: bytes=0-0 => 206 | ETag: \"a\" | Content-Range: bytes 0-0/3 || a")
            .bad("GET / | If-Range: \"a\" | Range: bytes=0-0 => 206 | ETag: \"b\" | Content-Range: bytes 0-0/3 || a"),
        like_200(
            m("not-modified-fields", "15.4.5", &["15.4.5#1"], "A 304 response must have the caching fields of the 200 response."),
            304,
            &REPEATED,
            |_| true,
        )
        .good("GET /a => 200 | ETag: \"a\" && GET /a | If-None-Match: \"a\" => 304 | ETag: \"a\"")
        .bad("GET /a => 200 | ETag: \"a\" | Vary: Accept && GET /a | If-None-Match: \"a\" => 304 | ETag: \"a\""),
        s("not-modified-metadata", "15.4.5", &["15.4.5#2"], "A 304 response should not describe the content that it leaves out.")
            .status(&[304])
            .check(|x| {
                let found = [CONTENT_TYPE, CONTENT_ENCODING, CONTENT_LANGUAGE].into_iter().find(|n| x.response.headers.has(n));
                found.map_or(Ok(()), |n| Err(format!("{n} was sent")))
            })
            .good("GET / | If-None-Match: \"a\" => 304 | ETag: \"a\"")
            .bad("GET / | If-None-Match: \"a\" => 304 | ETag: \"a\" | Content-Language: de"),
        m("precondition-on-error", "13.2.1", &["13.2.1#2"], "Conditions must be ignored if the request would fail without them.")
            .modes(TRAFFIC)
            .compare(
                |x| {
                    let conditional = [IF_MATCH, IF_NONE_MATCH, IF_MODIFIED_SINCE, IF_UNMODIFIED_SINCE].iter().any(|n| x.request.headers.has(n));
                    READ.iter().any(|m| x.method == **m).then(|| (format!("{} {}", x.method, same_resource(x)), vec![conditional.to_string()]))
                },
                |all| {
                    let plain: Vec<_> = all.iter().filter(|s| s.data[0] == "false").collect();
                    let fails = !plain.is_empty() && plain.iter().all(|s| (400..500).contains(&s.status));
                    let bad = all.iter().find(|s| s.data[0] == "true" && matches!(s.status, 304 | 412));
                    match bad {
                        Some(s) if fails => Err(format!("with a condition the answer is {}, without one {}", s.status, plain[0].status)),
                        _ => Ok(()),
                    }
                },
            )
            .good("GET /a => 404 && GET /a | If-None-Match: * => 404")
            .bad("GET /a => 404 && GET /a | If-None-Match: * => 304"),
        s("if-none-match-client", "13.1.2", &["13.1.2#2"], "To update a stored response with an entity tag, requests should use If-None-Match.")
            .client()
            .modes(ANALYZE)
            .methods(&["GET"])
            .status(&[304])
            .on_response(&ETAG)
            .check(|x| need(x.request.headers.has(&IF_NONE_MATCH), "the resource has an entity tag, but If-None-Match is missing"))
            .good("GET / | If-None-Match: \"a\" => 304 | ETag: \"a\"")
            .bad(&format!("GET / | If-Modified-Since: {D} => 304 | ETag: \"a\"")),
    ]
}
