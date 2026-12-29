//! Methods.

use cassia_core::Exchange;
use cassia_core::rule::{ALL, ANALYZE, LINT, RuleDef, TRAFFIC};
use http::header::*;
use http::{HeaderName, Method};

use super::messages::same_resource;
use super::syntax::needs;
use crate::{m, need, s};

/// Methods registered with IANA.
const KNOWN: &str = " ACL BASELINE-CONTROL BIND CHECKIN CHECKOUT CONNECT COPY DELETE GET HEAD LABEL LINK \
LOCK MERGE MKACTIVITY MKCALENDAR MKCOL MKREDIRECTREF MKWORKSPACE MOVE OPTIONS ORDERPATCH PATCH POST PRI \
PROPFIND PROPPATCH PUT QUERY REBIND REPORT SEARCH TRACE UNBIND UNCHECKOUT UNLINK UNLOCK UPDATE \
UPDATEREDIRECTREF VERSION-CONTROL ";

/// Fields of a GET response that HEAD should repeat. Fields that may only be
/// known after making the content are left out.
const LIKE_GET: [HeaderName; 7] = [
    ACCEPT_RANGES,
    CACHE_CONTROL,
    CONTENT_LANGUAGE,
    CONTENT_TYPE,
    ETAG,
    LAST_MODIFIED,
    VARY,
];

fn no_request_content(name: &str, method: &str, section: &str, id: &str) -> RuleDef {
    s(
        name,
        section,
        &[id],
        &format!("{method} requests should not have content."),
    )
    .client()
    .modes(LINT | ANALYZE)
    .methods(&[method])
    .check(|x| need(!x.request.body.is_present(), "the request has content"))
    .good(&format!("{method} /a => 204"))
    .bad(&format!(
        "{method} /a | Content-Type: text/plain || a => 204"
    ))
}

fn port(x: &Exchange) -> bool {
    let port = x.target.rsplit_once(':').map(|(_, p)| p);
    port.and_then(|p| p.parse::<u16>().ok())
        .is_some_and(|p| p > 0)
}

pub fn rules() -> Vec<RuleDef> {
    vec![
        m("head-not-supported", "9.1", &["9.1#1"], "Servers must support HEAD wherever they support GET.")
            .modes(TRAFFIC)
            .compare(
                |x| {
                    let get = x.method == Method::GET && x.class(2);
                    let head = x.method == Method::HEAD;
                    (get || head).then(|| (same_resource(x), vec![]))
                },
                |all| {
                    let get = all.iter().any(|s| s.method == Method::GET);
                    let head = all.iter().find(|s| s.method == Method::HEAD && matches!(s.status, 405 | 501));
                    match head {
                        Some(s) if get => Err(format!("GET works, but HEAD is answered with {}", s.status)),
                        _ => Ok(()),
                    }
                },
            )
            .good("GET /a => 204 && HEAD /a => 204")
            .bad("GET /a => 204 && HEAD /a => 405 | Allow: GET"),
        s("unknown-method", "9.1", &["9.1#2"], "Unknown methods should be answered with 501.")
            .modes(TRAFFIC)
            .when(|x| !KNOWN.contains(&format!(" {} ", x.method)))
            // Checks that come first, such as for credentials, may win.
            .when(|x| !matches!(x.status, 400 | 401 | 403 | 407 | 429))
            .check(|x| need(x.status == 501, format!("an unknown method was answered with {}", x.status)))
            .good("CASSIA / => 501")
            .bad("CASSIA / => 200"),
        no_request_content("get-content", "GET", "9.3.1", "9.3.1#1"),
        no_request_content("head-request-content", "HEAD", "9.3.2", "9.3.2#3"),
        no_request_content("delete-content", "DELETE", "9.3.5", "9.3.5#2"),
        m("head-content", "9.3.2", &["9.3.2#1"], "Responses to HEAD must not have content.")
            .wire()
            .methods(&["HEAD"])
            .check(|x| need(!x.response.body.is_present(), "the response has content"))
            .good("HEAD / => 200")
            .bad("HEAD / => 200 | Content-Type: text/plain || a"),
        s("head-like-get", "9.3.2", &["9.3.2#2"], "HEAD should be answered with the same fields as GET.")
            .modes(TRAFFIC)
            .compare(
                |x| {
                    let one = matches!(x.method, Method::GET | Method::HEAD) && x.status == 200;
                    let names = LIKE_GET.iter().filter(|n| x.response.headers.has(n));
                    one.then(|| (same_resource(x), names.map(|n| n.to_string()).collect()))
                },
                |all| {
                    let of = |m: Method| all.iter().filter(move |s| s.method == m);
                    let Some(head) = of(Method::HEAD).next() else { return Ok(()) };
                    let Some(get) = of(Method::GET).next() else { return Ok(()) };
                    // Only fields that every GET response had.
                    let missing: Vec<&str> = get.data.iter()
                        .filter(|n| of(Method::GET).all(|g| g.data.contains(n)) && !head.data.contains(n))
                        .map(String::as_str)
                        .collect();
                    need(missing.is_empty(), format!("the HEAD response lacks {}", missing.join(", ")))
                },
            )
            .good("GET /a => 200 | ETag: \"a\" && HEAD /a => 200 | ETag: \"a\"")
            .bad("GET /a => 200 | ETag: \"a\" && HEAD /a => 200"),
        s("created-without-location", "9.3.3", &["9.3.3#1"], "A POST that creates a resource should be answered with its Location.")
            .modes(ALL)
            .methods(&["POST"])
            .status(&[201])
            .check(|x| needs(x, &LOCATION))
            .good("POST /a => 201 | Location: /a/1")
            .bad("POST /a => 201"),
        m("put-status", "9.3.4", &["9.3.4#2"], "A PUT that replaced something must be answered with 200 or 204.")
            .methods(&["PUT"])
            .class(2)
            // 201 is for a new resource and 202 for work that is not done yet.
            .check(|x| need(matches!(x.status, 200 | 201 | 202 | 204), format!("PUT was answered with {}", x.status)))
            .good("PUT /a => 204")
            .bad("PUT /a => 205"),
        s("delete-status", "9.3.5", &["9.3.5#1"], "A successful DELETE should be answered with 200, 202 or 204.")
            .methods(&["DELETE"])
            .class(2)
            .check(|x| need(matches!(x.status, 200 | 202 | 204), format!("DELETE was answered with {}", x.status)))
            .good("DELETE /a => 204")
            .bad("DELETE /a => 205"),
        m("connect-port", "9.3.6", &["9.3.6#1"], "The target of CONNECT must have a port.")
            .client()
            .modes(ANALYZE)
            .methods(&["CONNECT"])
            .check(|x| need(port(x), "the target has no valid port"))
            .good("CONNECT a.test:443 => 200")
            .bad("CONNECT a.test => 400"),
        m("connect-bad-port", "9.3.6", &["9.3.6#2"], "CONNECT to an invalid port must be rejected.")
            .modes(ANALYZE)
            .methods(&["CONNECT"])
            .when(|x| !port(x))
            .check(|x| need(!x.class(2), "the request was accepted"))
            .good("CONNECT a.test:0 => 400")
            .bad("CONNECT a.test:0 => 200"),
        m("connect-length", "9.3.6", &["9.3.6#5", "8.6#6"], "A successful response to CONNECT must not have Content-Length or Transfer-Encoding.")
            .modes(ANALYZE)
            .methods(&["CONNECT"])
            .class(2)
            .check(|x| {
                let h = &x.response.headers;
                need(!h.has(&CONTENT_LENGTH) && !h.has(&TRANSFER_ENCODING), "the length of the content was sent")
            })
            .good("CONNECT a.test:443 => 200")
            .bad("CONNECT a.test:443 => 200 | Content-Length: 0"),
        s("options-without-allow", "9.3.7", &["9.3.7#1"], "A successful response to OPTIONS should say what is supported, for example with Allow.")
            .methods(&["OPTIONS"])
            .class(2)
            .when(|x| !x.request.headers.has(&ACCESS_CONTROL_REQUEST_METHOD))
            .check(|x| {
                let names = [ALLOW, ACCEPT_RANGES, HeaderName::from_static("accept-patch"), HeaderName::from_static("accept-post"), HeaderName::from_static("dav")];
                need(names.iter().any(|n| x.response.headers.has(n)), "Allow is missing")
            })
            .good("OPTIONS /a => 204 | Allow: GET, HEAD")
            .bad("OPTIONS /a => 204"),
        m("options-content-type", "9.3.7", &["9.3.7#3"], "An OPTIONS request with content needs a Content-Type.")
            .client()
            .modes(ANALYZE)
            .methods(&["OPTIONS"])
            .when(|x| x.request.body.is_present())
            .check(|x| need(x.request.headers.has(&CONTENT_TYPE), "Content-Type is missing"))
            .good("OPTIONS /a | Content-Type: text/plain || a => 204 | Allow: GET")
            .bad("OPTIONS /a || a => 204 | Allow: GET"),
        s("trace-reflects", "9.3.8", &["9.3.8#1"], "TRACE should be answered with the request that was received.")
            .modes(TRAFFIC)
            .methods(&["TRACE"])
            .status(&[200])
            .when(|x| x.response.body.is_empty() || x.response.body.bytes().is_some())
            .check(|x| need(x.response.body.bytes().is_some_and(|b| b.starts_with(b"TRACE ")), "the content is not the request"))
            .good("TRACE /a => 200 | Content-Type: message/http || TRACE /a HTTP/1.1\\r\\n\\r\\n")
            .bad("TRACE /a => 200 | Content-Type: text/plain || ok"),
        m("trace-secrets", "9.3.8", &["9.3.8#2"], "TRACE requests must not contain credentials.")
            .client()
            .modes(LINT | ANALYZE)
            .methods(&["TRACE"])
            .check(|x| {
                let secret = [AUTHORIZATION, COOKIE, PROXY_AUTHORIZATION].into_iter().find(|n| x.request.headers.has(n));
                secret.map_or(Ok(()), |n| Err(format!("the request has {n}")))
            })
            .good("TRACE /a => 405 | Allow: GET")
            .bad("TRACE /a | Cookie: a=b => 405 | Allow: GET"),
        s("trace-returns-secrets", "9.3.8", &["9.3.8#3"], "Responses to TRACE should leave out credentials.")
            .modes(TRAFFIC)
            .methods(&["TRACE"])
            .status(&[200])
            .when(|x| x.response.body.bytes().is_some())
            .check(|x| {
                let body = x.response.body.bytes().map(|b| String::from_utf8_lossy(b).to_ascii_lowercase()).unwrap_or_default();
                let secret = ["\nauthorization:", "\ncookie:", "\nproxy-authorization:"].iter().any(|n| body.contains(n));
                need(!secret, "the content repeats credentials")
            })
            .good("TRACE /a => 200 | Content-Type: message/http || TRACE /a HTTP/1.1\\r\\nHost: a\\r\\n\\r\\n")
            .bad("TRACE /a => 200 | Content-Type: message/http || TRACE /a HTTP/1.1\\r\\nCookie: a=b\\r\\n\\r\\n"),
        m("trace-content", "9.3.8", &["9.3.8#4"], "TRACE requests must not have content.")
            .client()
            .modes(LINT | ANALYZE)
            .methods(&["TRACE"])
            .check(|x| need(!x.request.body.is_present(), "the request has content"))
            .good("TRACE /a => 405 | Allow: GET")
            .bad("TRACE /a | Content-Type: text/plain || a => 405 | Allow: GET"),
    ]
}
