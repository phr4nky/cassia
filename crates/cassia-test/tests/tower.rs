//! Any tower service works, whatever its content and error types are.

use std::convert::Infallible;
use std::time::Duration;

use bytes::Bytes;
use cassia_test::{BoxError, Cassia};
use http::{Request, Response, StatusCode};
use http_body_util::{Empty, Full};
use tower::{ServiceBuilder, service_fn};

const SPEC: &str = "
openapi: 3.1.0
info: { title: Demo, version: '1' }
paths:
  /hello:
    get:
      responses:
        '200': { description: ok, content: { text/plain: {} } }
";

async fn plain(request: Request<Full<Bytes>>) -> Result<Response<Full<Bytes>>, std::io::Error> {
    let mut response = Response::new(Full::new(Bytes::new()));
    match request.method().as_str() {
        "OPTIONS" => {
            *response.status_mut() = StatusCode::NO_CONTENT;
            response
                .headers_mut()
                .insert("allow", "GET, HEAD, OPTIONS".parse().unwrap());
        }
        method => {
            response
                .headers_mut()
                .insert("content-type", "text/plain".parse().unwrap());
            if method == "GET" {
                *response.body_mut() = Full::new(Bytes::from("hi"));
            }
        }
    }
    Ok(response)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_plain_service() {
    Cassia::from_text(SPEC)
        .tower(service_fn(plain))
        .run()
        .await
        .assert_no_warnings();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_service_with_middleware_and_boxed_errors() {
    let service = ServiceBuilder::new()
        .concurrency_limit(4)
        .timeout(Duration::from_secs(5))
        .map_request(|r: Request<Full<Bytes>>| r)
        .service(service_fn(plain));
    Cassia::from_text(SPEC)
        .tower(service)
        .run()
        .await
        .assert_no_warnings();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_service_without_content() {
    let service = service_fn(|_: Request<Full<Bytes>>| async {
        Ok::<_, Infallible>(Response::new(Empty::<Bytes>::new()))
    });
    let outcome = Cassia::from_text(SPEC).tower(service).run().await;
    assert!(
        outcome
            .report
            .findings
            .iter()
            .any(|f| f.rule == "rfc9110/options-without-allow")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn axum_with_middleware() {
    use axum::{Router, routing::get};
    let app =
        Router::new()
            .route("/hello", get(|| async { "hi" }))
            .layer(axum::middleware::from_fn(
                |request: axum::extract::Request, next: axum::middleware::Next| async move {
                    let mut response = next.run(request).await;
                    response
                        .headers_mut()
                        .insert("etag", "bad".parse().unwrap());
                    response
                },
            ));
    let outcome = Cassia::from_text(SPEC).axum(app).run().await;
    assert!(
        outcome
            .report
            .findings
            .iter()
            .any(|f| f.rule == "rfc9110/valid-etag")
    );
    assert!(outcome.report.problems.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failing_service_is_a_problem() {
    let service = service_fn(|_: Request<Full<Bytes>>| async {
        Err::<Response<Full<Bytes>>, BoxError>("broken".into())
    });
    let error = Cassia::from_text(SPEC)
        .tower(service)
        .try_run()
        .await
        .unwrap_err();
    assert!(error.contains("broken"), "{error}");
}
