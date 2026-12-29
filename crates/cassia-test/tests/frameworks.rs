//! The same small shop, once right and once wrong, in each framework.
#![cfg(feature = "phurax")]

use cassia_core::Severity;
use cassia_test::{Cassia, Outcome};
use http::header::{ALLOW, CONTENT_TYPE, ETAG, IF_NONE_MATCH, LOCATION, SET_COOKIE};
use http::{HeaderMap, HeaderName, Method, StatusCode};

const SPEC: &str = r##"
openapi: 3.1.0
info: { title: Shop, version: "1" }
paths:
  /items/{id}:
    get:
      parameters: [{ name: id, in: path, required: true, schema: { type: integer }, example: 7 }]
      responses:
        "200":
          description: ok
          headers: { ETag: { required: true, schema: { type: string } } }
          content:
            application/json:
              schema: { type: object, required: [id], properties: { id: { type: integer } } }
  /items:
    post:
      requestBody: { required: true, content: { application/json: { schema: { type: object } } } }
      responses:
        "201": { description: made }
  /login:
    get:
      responses:
        "200": { description: ok, content: { text/plain: {} } }
"##;

type Answer = (StatusCode, Vec<(HeaderName, &'static str)>, &'static str);

/// What the shop answers. Both frameworks use this, so they can only differ
/// in what they do themselves.
fn answer(right: bool, method: &Method, path: &str, headers: &HeaderMap) -> Answer {
    let json = "application/json";
    let text = "text/plain; charset=utf-8";
    let known = match path {
        "/items/7" => "GET, HEAD, OPTIONS",
        "/items" => "POST, OPTIONS",
        "/login" => "GET, HEAD, OPTIONS",
        _ => {
            return (
                StatusCode::NOT_FOUND,
                vec![(CONTENT_TYPE, text)],
                "no such page",
            );
        }
    };
    match (method.as_str(), path) {
        ("OPTIONS", _) if right => (StatusCode::NO_CONTENT, vec![(ALLOW, known)], ""),
        ("GET" | "HEAD", "/items/7") => {
            let tag = if right { "\"v1\"" } else { "v1" };
            if right && headers.get(IF_NONE_MATCH).is_some_and(|v| v == tag) {
                return (StatusCode::NOT_MODIFIED, vec![(ETAG, tag)], "");
            }
            let content = if right {
                "{\"id\": 7}"
            } else {
                "{\"id\": \"7\"}"
            };
            (
                StatusCode::OK,
                vec![(ETAG, tag), (CONTENT_TYPE, json)],
                content,
            )
        }
        ("GET" | "HEAD", "/login") => {
            let cookie = if right {
                "__Host-id=1; Path=/; Secure; HttpOnly"
            } else {
                "__Host-id=1; Path=/"
            };
            (
                StatusCode::OK,
                vec![(SET_COOKIE, cookie), (CONTENT_TYPE, text)],
                "welcome",
            )
        }
        ("POST", "/items") => {
            let headers = if right {
                vec![(LOCATION, "/items/7")]
            } else {
                vec![]
            };
            (StatusCode::CREATED, headers, "")
        }
        ("CASSIA", _) if right => (
            StatusCode::NOT_IMPLEMENTED,
            vec![(CONTENT_TYPE, text)],
            "unknown method",
        ),
        _ if right => (
            StatusCode::METHOD_NOT_ALLOWED,
            vec![(ALLOW, known), (CONTENT_TYPE, text)],
            "not allowed",
        ),
        _ => (
            StatusCode::METHOD_NOT_ALLOWED,
            vec![(CONTENT_TYPE, text)],
            "not allowed",
        ),
    }
}

fn fill(mut to: HeaderMap, from: Vec<(HeaderName, &'static str)>) -> HeaderMap {
    from.into_iter().for_each(|(n, v)| {
        to.insert(n, v.parse().unwrap());
    });
    to
}

fn with_axum(right: bool) -> axum::Router {
    axum::Router::new().fallback(
        move |method: Method, uri: http::Uri, headers: HeaderMap| async move {
            let (status, fields, body) = answer(right, &method, uri.path(), &headers);
            let mut response = axum::response::Response::new(axum::body::Body::from(body));
            *response.status_mut() = status;
            *response.headers_mut() = fill(HeaderMap::new(), fields);
            response
        },
    )
}

fn with_phurax(right: bool) -> phurax_http::Router {
    phurax_http::Router::new().fallback(move |request: phurax_http::extract::Request| async move {
        let (status, fields, body) = answer(
            right,
            request.method(),
            request.uri().path(),
            request.headers(),
        );
        let mut response = http::Response::new(phurax_http::body::Body::new(
            http_body_util::Full::new(bytes::Bytes::from(body)),
        ));
        *response.status_mut() = status;
        *response.headers_mut() = fill(HeaderMap::new(), fields);
        response
    })
}

fn setup() -> Cassia {
    Cassia::from_text(SPEC).allow_writes()
}

fn found(outcome: &Outcome) -> Vec<(String, String, String)> {
    let one = |f: &cassia_core::Finding| (f.rule.clone(), f.place.clone(), f.message.clone());
    outcome.report.findings.iter().map(one).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_right_app_passes() {
    setup()
        .axum(with_axum(true))
        .run()
        .await
        .assert_no_warnings();
    setup()
        .phurax(with_phurax(true))
        .run()
        .await
        .assert_no_warnings();
}

#[tokio::test(flavor = "multi_thread")]
async fn the_wrong_app_fails_in_the_same_way() {
    let axum = setup().axum(with_axum(false)).run().await;
    let phurax = setup().phurax(with_phurax(false)).run().await;
    assert_eq!(found(&axum), found(&phurax));

    let mut rules: Vec<_> = axum
        .report
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Error)
        .map(|f| f.rule.as_str())
        .collect();
    rules.dedup();
    assert_eq!(
        rules,
        [
            "cookies/host-prefix",
            "openapi/response-content",
            "rfc9110/not-allowed-without-allow",
            "rfc9110/valid-etag"
        ]
    );
    assert!(
        axum.report
            .rule("rfc9110/created-without-location")
            .unwrap()
            .failed
            > 0
    );
}

#[tokio::test(flavor = "multi_thread")]
#[should_panic(expected = "rfc9110/valid-etag")]
async fn the_panic_shows_the_report() {
    setup().axum(with_axum(false)).run().await.assert_clean();
}

#[tokio::test(flavor = "multi_thread")]
async fn rules_about_connections_run() {
    let outcome = setup().axum(with_axum(true)).run().await;
    assert!(outcome.report.rule("rfc9110/date-missing").unwrap().applied > 0);
}
