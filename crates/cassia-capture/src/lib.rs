//! A reverse proxy on this computer that records what passes through it.
//!
//! Clients talk to it without TLS; it reaches the target over TLS if that
//! has an `https` URL. Credentials are removed before an exchange is handed
//! over.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::SystemTime;

use bytes::{Bytes, BytesMut};
use cassia_core::{Body, Exchange, Headers, Message, Origin, grammar, redact};
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Request, Response, StatusCode, Uri, Version};
use http_body::{Body as HttpBody, Frame};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_rustls::{ConfigBuilderExt, HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::net::TcpListener;

/// Larger content is counted but not kept.
const MAX_BODY: usize = 2 * 1024 * 1024;
/// Name of this proxy in `Via`.
const NAME: &str = "cassia";

type BoxError = Box<dyn std::error::Error + Send + Sync>;
type ProxyBody = UnsyncBoxBody<Bytes, BoxError>;
type Recorder = Arc<dyn Fn(Exchange) + Send + Sync>;

/// Where requests are sent.
#[derive(Clone, Debug)]
pub struct Target {
    secure: bool,
    authority: String,
    base: String,
}

impl Target {
    /// Parses a base URL such as `https://api.example.com`.
    pub fn new(url: &str) -> Result<Self, String> {
        let parts = grammar::uri_ref(url).ok_or_else(|| format!("`{url}` is not a URL"))?;
        let secure = match parts.scheme {
            Some("http") => false,
            Some("https") => true,
            _ => return Err(format!("`{url}` does not start with http:// or https://")),
        };
        match parts.authority {
            Some(a) if a.contains('@') => Err("the URL must not have credentials".into()),
            Some(a) if !a.is_empty() => Ok(Self {
                secure,
                authority: a.to_string(),
                base: parts.path.trim_end_matches('/').to_string(),
            }),
            _ => Err("the URL has no host".into()),
        }
    }
}

struct Proxy {
    target: Target,
    client: Client<HttpsConnector<HttpConnector>, ProxyBody>,
    recorder: Recorder,
}

/// Forwards requests until `stop` is ready. The recorder gets each exchange
/// as soon as its content was passed on completely.
///
/// The listener should be bound to this computer only: whoever reaches the
/// proxy reaches the target.
pub async fn run(
    listener: TcpListener,
    target: Target,
    recorder: impl Fn(Exchange) + Send + Sync + 'static,
    stop: impl Future<Output = ()>,
) -> Result<(), String> {
    // The other provider needs a C compiler and CMake to build.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .try_with_platform_verifier()
        .map_err(|e| e.to_string())?
        .with_no_client_auth();
    let connector = HttpsConnectorBuilder::new()
        .with_tls_config(tls)
        .https_or_http()
        .enable_http1()
        .build();
    let client = Client::builder(TokioExecutor::new()).build(connector);
    let proxy = Arc::new(Proxy {
        target,
        client,
        recorder: Arc::new(recorder),
    });
    let mut connections = tokio::task::JoinSet::new();
    tokio::pin!(stop);
    loop {
        let stream = tokio::select! {
            () = &mut stop => break,
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => stream,
                Err(_) => continue,
            },
            Some(_) = connections.join_next() => continue,
        };
        let proxy = proxy.clone();
        let service = service_fn(move |request| {
            let proxy = proxy.clone();
            async move { Ok::<_, std::convert::Infallible>(proxy.answer(request).await) }
        });
        connections.spawn(async move {
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
    }
    connections.shutdown().await;
    Ok(())
}

impl Proxy {
    async fn answer(&self, request: Request<Incoming>) -> Response<ProxyBody> {
        // A page in a browser could otherwise use a name that resolves to
        // this computer to reach the target.
        if !is_local(request.headers().get(header::HOST)) {
            return message(StatusCode::FORBIDDEN, "Use localhost to reach this proxy.");
        }
        let via = request
            .headers()
            .get_all(header::VIA)
            .iter()
            .filter_map(|v| v.to_str().ok());
        if via
            .flat_map(grammar::split_list)
            .any(|v| v.split(' ').nth(1) == Some(NAME))
        {
            return message(StatusCode::LOOP_DETECTED, "This proxy forwards to itself.");
        }
        let (mut parts, body) = request.into_parts();
        let Target {
            secure,
            authority,
            base,
        } = &self.target;
        let path = parts.uri.path_and_query().map_or("/", |p| p.as_str());
        let target = format!("{base}{path}");
        let scheme = if *secure { "https" } else { "http" };
        let Ok(uri) = format!("{scheme}://{authority}{target}").parse::<Uri>() else {
            return message(StatusCode::BAD_REQUEST, "The target is not valid.");
        };
        let Ok(host) = HeaderValue::from_str(authority) else {
            return message(
                StatusCode::BAD_GATEWAY,
                "The host of the target is not valid.",
            );
        };
        parts.headers.insert(header::HOST, host);

        let mut x = Exchange::new(Origin::Recorded, parts.method.clone(), target, 0);
        x.secure = Some(*secure);
        x.authority = Some(authority.clone());
        x.request_version = Some(parts.version);
        x.request.headers = Headers::from(&parts.headers);

        parts.uri = uri;
        prepare(&mut parts.headers, parts.version);
        parts.version = Version::HTTP_11;
        let sent = Copy::default();
        let body = Tee {
            inner: body,
            copy: sent.clone(),
            done: None,
        };
        let forwarded = Request::from_parts(parts, ProxyBody::new(body.map_err(Into::into)));
        let response = match self.client.request(forwarded).await {
            Ok(response) => response,
            Err(e) => {
                return message(
                    StatusCode::BAD_GATEWAY,
                    &format!("The target did not answer: {e}"),
                );
            }
        };

        let (mut parts, body) = response.into_parts();
        x.received = Some(SystemTime::now());
        x.status = parts.status.as_u16();
        x.response_version = Some(parts.version);
        x.response.headers = Headers::from(&parts.headers);
        prepare(&mut parts.headers, parts.version);
        parts.version = Version::HTTP_11;
        let done = Done {
            exchange: Some(x),
            sent,
            received: Copy::default(),
            recorder: self.recorder.clone(),
        };
        let mut body = Tee {
            inner: body,
            copy: done.received.clone(),
            done: Some(done),
        };
        if body.inner.is_end_stream() {
            body.end();
        }
        Response::from_parts(parts, ProxyBody::new(body.map_err(Into::into)))
    }
}

fn is_local(host: Option<&HeaderValue>) -> bool {
    let host = host.and_then(|h| h.to_str().ok()).unwrap_or_default();
    let name = match host.rsplit_once(':') {
        Some((name, port)) if !port.contains(']') => name,
        _ => host,
    };
    ["localhost", "127.0.0.1", "[::1]"].contains(&name.to_ascii_lowercase().as_str())
}

/// Removes fields for one connection only and names this proxy.
fn prepare(headers: &mut HeaderMap, version: Version) {
    let named: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(grammar::split_list)
        .filter_map(|n| n.parse().ok())
        .collect();
    let known = [
        header::CONNECTION,
        header::PROXY_AUTHENTICATE,
        header::PROXY_AUTHORIZATION,
        header::TE,
        header::TRAILER,
        header::TRANSFER_ENCODING,
        header::UPGRADE,
        HeaderName::from_static("keep-alive"),
        HeaderName::from_static("proxy-connection"),
    ];
    for name in named.iter().chain(&known) {
        headers.remove(name);
    }
    let version = if version == Version::HTTP_10 {
        "1.0"
    } else {
        "1.1"
    };
    if let Ok(via) = HeaderValue::from_str(&format!("{version} {NAME}")) {
        headers.append(header::VIA, via);
    }
}

fn message(status: StatusCode, text: &str) -> Response<ProxyBody> {
    let body = Full::new(Bytes::from(format!("{text}\n"))).map_err(|e| match e {});
    let mut response = Response::new(ProxyBody::new(body));
    *response.status_mut() = status;
    let media = HeaderValue::from_static("text/plain; charset=utf-8");
    response.headers_mut().insert(header::CONTENT_TYPE, media);
    response
}

/// The part of a body that passed through so far.
#[derive(Clone, Default)]
struct Copy(Arc<Mutex<Passed>>);

#[derive(Default)]
struct Passed {
    bytes: BytesMut,
    len: u64,
    trailers: Headers,
    complete: bool,
}

impl Copy {
    fn with<T>(&self, f: impl FnOnce(&mut Passed) -> T) -> T {
        f(&mut self.0.lock().expect("no panic while locked"))
    }

    fn message(&self, headers: Headers) -> Message {
        self.with(|p| {
            let whole = p.complete && p.bytes.len() as u64 == p.len;
            let body = match (p.complete, p.len) {
                (false, _) => Body::Unknown,
                (true, 0) => Body::Empty,
                (true, len) => Body::Some {
                    len: Some(len),
                    bytes: whole.then(|| p.bytes.split().freeze()),
                },
            };
            Message {
                headers,
                body,
                trailers: std::mem::take(&mut p.trailers),
            }
        })
    }
}

/// Hands the exchange over once the response ended, also if it was cut off.
struct Done {
    exchange: Option<Exchange>,
    sent: Copy,
    received: Copy,
    recorder: Recorder,
}

impl Drop for Done {
    fn drop(&mut self) {
        let Some(mut x) = self.exchange.take() else {
            return;
        };
        x.request = self.sent.message(std::mem::take(&mut x.request.headers));
        x.response = self
            .received
            .message(std::mem::take(&mut x.response.headers));
        redact::exchange(&mut x);
        (self.recorder)(x);
    }
}

/// Passes a body on and keeps a copy.
struct Tee {
    inner: Incoming,
    copy: Copy,
    done: Option<Done>,
}

impl Tee {
    fn end(&mut self) {
        self.copy.with(|p| p.complete = true);
        self.done = None;
    }
}

impl HttpBody for Tee {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        let frame = ready!(Pin::new(&mut self.inner).poll_frame(cx));
        match &frame {
            None => self.end(),
            Some(Err(_)) => {}
            Some(Ok(frame)) => {
                self.copy.with(|p| {
                    if let Some(data) = frame.data_ref() {
                        p.len += data.len() as u64;
                        if p.bytes.len() + data.len() <= MAX_BODY {
                            p.bytes.extend_from_slice(data);
                        }
                    }
                    if let Some(trailers) = frame.trailers_ref() {
                        p.trailers = Headers::from(trailers);
                    }
                });
                // With a known length nobody asks for another frame.
                if self.inner.is_end_stream() {
                    self.end();
                }
            }
        }
        Poll::Ready(frame)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for Tee {
    fn drop(&mut self) {
        // A request without content is never polled.
        if self.inner.is_end_stream() {
            self.end();
        }
    }
}
