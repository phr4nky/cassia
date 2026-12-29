//! Status codes.

use cassia_core::rule::{ALL, ANALYZE, RuleDef, TRAFFIC};
use http::header::*;
use http::{Method, Version};

use super::syntax::needs;
use crate::{m, need, s};

pub fn rules() -> Vec<RuleDef> {
    vec![
        m(
            "status-range",
            "15",
            &[],
            "Status codes are numbers from 100 to 599.",
        )
        .modes(TRAFFIC)
        // Recorders write 0 for requests that never got an answer.
        .when(|x| x.status != 0)
        .check(|x| {
            need(
                (100..600).contains(&x.status),
                format!("the status is {}", x.status),
            )
        })
        .good("GET / => 200")
        .bad("GET / => 700"),
        m(
            "informational-for-http-1-0",
            "15.2",
            &["15.2#1", "7.8#8"],
            "HTTP/1.0 requests must not be answered with a 1xx status.",
        )
        .modes(ANALYZE)
        .class(1)
        .when(|x| x.request_version == Some(Version::HTTP_10))
        .check(|_| Err("the request was HTTP/1.0".into()))
        .good("GET / HTTP/1.0 => 200")
        .bad("GET / HTTP/1.0 => 101 | Upgrade: a | Connection: upgrade"),
        m(
            "switching-without-upgrade",
            "15.2.2",
            &["15.2.2#1", "7.8#2"],
            "A 101 response must name the new protocol in Upgrade.",
        )
        .status(&[101])
        .check(|x| needs(x, &UPGRADE))
        .good("GET / | Upgrade: a => 101 | Upgrade: a | Connection: upgrade")
        .bad("GET / | Upgrade: a => 101"),
        m(
            "switching-to-other-protocol",
            "7.8",
            &["7.8#4"],
            "Servers must only switch to a protocol the request asked for.",
        )
        .modes(TRAFFIC)
        .status(&[101])
        .on_response(&UPGRADE)
        .check(|x| {
            let other = x
                .response
                .headers
                .list(&UPGRADE)
                .find(|p| !x.request.headers.list_has(&UPGRADE, p));
            other.map_or(Ok(()), |p| Err(format!("the request did not ask for {p}")))
        })
        .good("GET / | Upgrade: a => 101 | Upgrade: a | Connection: upgrade")
        .bad("GET / | Upgrade: a => 101 | Upgrade: b | Connection: upgrade"),
        m(
            "content-not-allowed",
            "6.4.1",
            &[],
            "Responses with a 1xx, 204 or 304 status have no content.",
        )
        .wire()
        .class(1)
        .status(&[204, 304])
        .check(|x| need(!x.response.body.is_present(), "the response has content"))
        .good("GET / => 204")
        .bad("GET / => 204 | Content-Type: text/plain || a"),
        m(
            "reset-content",
            "15.3.6",
            &["15.3.6#1"],
            "A 205 response must not have content.",
        )
        .status(&[205])
        .check(|x| need(!x.response.body.is_present(), "the response has content"))
        .good("POST / => 205")
        .bad("POST / => 205 | Content-Type: text/plain || a"),
        s(
            "choices-without-content",
            "15.4.1",
            &["15.4.1#2"],
            "A 300 response should list the choices.",
        )
        .status(&[300])
        .when(|x| x.method != Method::HEAD)
        .check(|x| need(!x.response.body.is_empty(), "the response has no content"))
        .good("GET / => 300 | Content-Type: text/plain || a")
        .bad("GET / => 300"),
        s(
            "redirect-without-location",
            "15.4",
            &["15.4.2#1", "15.4.3#1", "15.4.8#2", "15.4.9#1"],
            "Redirects with 301, 302, 307 or 308 should have a Location.",
        )
        .status(&[301, 302, 307, 308])
        .check(|x| needs(x, &LOCATION))
        .good("GET / => 301 | Location: /a")
        .bad("GET / => 301"),
        s(
            "error-without-content",
            "15.5",
            &["15.5#1", "15.6#1", "15.5.7#1", "15.5.10#1", "15.6.6#1"],
            "Errors should be explained in the content.",
        )
        .modes(TRAFFIC)
        .class(4)
        .class(5)
        .when(|x| x.method != Method::HEAD)
        .check(|x| need(!x.response.body.is_empty(), "the response has no content"))
        .good("GET / => 404 | Content-Type: text/plain || no such page")
        .bad("GET / => 404"),
        m(
            "unauthorized-without-challenge",
            "15.5.2",
            &["15.5.2#1", "11.6.1#1", "11.4#1"],
            "A 401 response must have a challenge in WWW-Authenticate.",
        )
        .status(&[401])
        .check(|x| needs(x, &WWW_AUTHENTICATE))
        .good("GET / => 401 | WWW-Authenticate: Basic realm=\"a\"")
        .bad("GET / => 401"),
        m(
            "proxy-without-challenge",
            "15.5.8",
            &["15.5.8#1", "11.7.1#1", "11.4#2"],
            "A 407 response must have a challenge in Proxy-Authenticate.",
        )
        .status(&[407])
        .check(|x| needs(x, &PROXY_AUTHENTICATE))
        .good("GET / => 407 | Proxy-Authenticate: Basic realm=\"a\"")
        .bad("GET / => 407"),
        m(
            "not-allowed-without-allow",
            "15.5.6",
            &["15.5.6#1", "10.2.1#1"],
            "A 405 response must list the supported methods in Allow.",
        )
        .modes(ALL)
        .status(&[405])
        .check(|x| {
            needs(x, &ALLOW)?;
            need(
                !x.response.headers.list_has(&ALLOW, x.method.as_str()),
                format!("Allow lists {}, which was just refused", x.method),
            )
        })
        .good("PUT / => 405 | Allow: GET, HEAD")
        .bad("PUT / => 405")
        .bad("PUT / => 405 | Allow: GET, PUT"),
        m(
            "upgrade-required",
            "15.5.22",
            &["15.5.22#1", "7.8#5"],
            "A 426 response must name the needed protocol in Upgrade.",
        )
        .status(&[426])
        .check(|x| needs(x, &UPGRADE))
        .good("GET / => 426 | Upgrade: HTTP/2 | Connection: upgrade")
        .bad("GET / => 426"),
    ]
}
