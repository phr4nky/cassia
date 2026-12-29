//! Traffic through the proxy, recorded and judged live.

use std::io::Cursor;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::http::header::{ETAG, SET_COOKIE};
use axum::routing::{any, get, post};
use cassia_capture::{Target, run};
use cassia_core::config::Config;
use cassia_core::{Exchange, Mode, Runner, Tally};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn listen() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    (listener, address)
}

async fn raw(address: &str, text: String) -> String {
    let mut stream = TcpStream::connect(address).await.unwrap();
    stream.write_all(text.as_bytes()).await.unwrap();
    let mut out = String::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_string(&mut out))
        .await
        .unwrap()
        .unwrap();
    out
}

type Seen = Arc<Mutex<Vec<Exchange>>>;

/// An API behind a proxy; returns the proxy's address and what it recorded.
async fn setup() -> (String, Seen) {
    let app = Router::new()
        .route(
            "/tag",
            get(|| async { ([(ETAG, "bad"), (SET_COOKIE, "sid=secret99")], "hello") }),
        )
        .route("/echo", post(|body: String| async move { body }))
        .route(
            "/headers",
            any(|headers: axum::http::HeaderMap| async move { format!("{headers:?}") }),
        );
    let (listener, api) = listen().await;
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let (listener, proxy) = listen().await;
    let seen = Seen::default();
    let copy = seen.clone();
    let target = Target::new(&format!("http://{api}")).unwrap();
    tokio::spawn(run(
        listener,
        target,
        move |x| copy.lock().unwrap().push(x),
        std::future::pending(),
    ));
    (proxy, seen)
}

#[tokio::test(flavor = "multi_thread")]
async fn recorded_and_live_findings_are_the_same() {
    let (proxy, seen) = setup().await;
    for request in [
        "GET /tag?access_token=secret99 HTTP/1.1\r\nAuthorization: Bearer secret99",
        "HEAD /tag HTTP/1.1\r\nCookie: sid=secret99",
        "POST /echo HTTP/1.1\r\nContent-Length: 24\r\nContent-Type: application/json",
        "GET /missing HTTP/1.1\r\nAccept: a/b;q=0.12345",
    ] {
        let body = if request.starts_with("POST") {
            "{\"password\": \"secret99\"}"
        } else {
            ""
        };
        let answer = raw(
            &proxy,
            format!("{request}\r\nHost: {proxy}\r\nConnection: close\r\n\r\n{body}"),
        )
        .await;
        assert!(
            answer.starts_with("HTTP/1.1 ") && answer.contains("via: 1.1 cassia"),
            "{answer}"
        );
    }
    let mut seen = std::mem::take(&mut *seen.lock().unwrap());
    assert_eq!(seen.len(), 4);
    assert!(!format!("{seen:?}").contains("secret99"));
    assert_eq!(seen[2].request.body.len(), Some(24));

    let mut rules = cassia_rules_rfc9110::rules();
    rules.extend(cassia_rules_cookies::rules());
    let runner = Runner::new(&rules, Mode::Analyze, &Config::default());
    let mut file = Cursor::new(Vec::new());
    let mut writer = cassia_har::Writer::new(&mut file).unwrap();
    let mut tally = Tally::default();
    for (i, x) in seen.iter_mut().enumerate() {
        x.position = Some(i as u64);
        writer.write(x).unwrap();
        tally = tally.merge(runner.check_all(std::slice::from_ref(x)));
    }
    let live = runner.finish(tally, "same");
    let recorded =
        cassia_engine::analyze(file.get_ref().as_slice(), None, &runner, "same").unwrap();
    assert_eq!(live, recorded);
    let found: Vec<_> = live.findings.iter().map(|f| f.rule.as_str()).collect();
    assert!(
        found.contains(&"rfc9110/valid-etag") && found.contains(&"rfc9110/weight"),
        "{found:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn connection_fields_are_not_forwarded() {
    let (proxy, _) = setup().await;
    let answer = raw(&proxy, format!("GET /headers HTTP/1.1\r\nHost: {proxy}\r\nConnection: close, X-Mine\r\nX-Mine: 1\r\nX-Other: 2\r\nTE: trailers\r\n\r\n")).await;
    assert!(
        answer.contains("x-other") && !answer.contains("x-mine") && !answer.contains("trailers"),
        "{answer}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn only_this_computer_may_use_it() {
    let (proxy, seen) = setup().await;
    let answer = raw(
        &proxy,
        "GET /tag HTTP/1.1\r\nHost: evil.test\r\nConnection: close\r\n\r\n".into(),
    )
    .await;
    assert!(answer.starts_with("HTTP/1.1 403"), "{answer}");
    let answer = raw(
        &proxy,
        format!(
            "GET /tag HTTP/1.1\r\nHost: {proxy}\r\nVia: 1.1 cassia\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(answer.starts_with("HTTP/1.1 508"), "{answer}");
    assert!(seen.lock().unwrap().is_empty());
}

#[test]
fn targets() {
    for bad in ["example.com", "ftp://a", "http://", "https://me:pw@a"] {
        assert!(Target::new(bad).is_err(), "{bad}");
    }
}
