//! An HTTP/1.1 client that keeps what a server really sent.
//!
//! Usual clients hide the mistakes a conformance check looks for: content
//! after a response to `HEAD`, repeated fields, a wrong `Content-Length`.

use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use bytes::{Buf, Bytes, BytesMut};
use cassia_core::{Body, Exchange, Headers, Message, Origin, grammar};
use http::{HeaderName, HeaderValue, Method, Version, header};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout_at};
use tokio_rustls::TlsConnector;

use crate::probe::{BoxFuture, Request, Transport};

const MAX_HEAD: usize = 256 * 1024;
/// Larger content is counted but not kept.
const MAX_BODY: usize = 32 * 1024 * 1024;
/// How long to wait for content that must not be there.
const STRAY: Duration = Duration::from_millis(5);

trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Stream for T {}

struct Connection {
    stream: Pin<Box<dyn Stream>>,
    buffer: BytesMut,
}

/// Sends requests to one server.
pub struct Client {
    secure: bool,
    host: String,
    port: u16,
    authority: String,
    base: Option<String>,
    timeout: Duration,
    tls: Option<TlsConnector>,
    idle: Mutex<Vec<Connection>>,
}

impl Client {
    /// Prepares a client for a base URL such as `http://localhost:3000/v1`.
    pub fn new(url: &str, timeout: Duration) -> Result<Self, String> {
        let parts = grammar::uri_ref(url).ok_or_else(|| format!("`{url}` is not a URL"))?;
        let secure = match parts.scheme {
            Some("http") => false,
            Some("https") => true,
            _ => return Err(format!("`{url}` does not start with http:// or https://")),
        };
        let authority = parts
            .authority
            .filter(|a| !a.is_empty())
            .ok_or("the URL has no host")?;
        if authority.contains('@') {
            return Err("put credentials into a header, not into the URL".into());
        }
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) if !port.contains(']') => (
                host,
                port.parse()
                    .map_err(|_| format!("`{port}` is not a port"))?,
            ),
            _ => (authority, if secure { 443 } else { 80 }),
        };
        let base = parts.path.trim_end_matches('/');
        Ok(Self {
            secure,
            host: host.trim_matches(['[', ']']).to_string(),
            port,
            authority: authority.to_string(),
            base: (!base.is_empty()).then(|| base.to_string()),
            timeout,
            tls: if secure { Some(tls()?) } else { None },
            idle: Mutex::new(Vec::new()),
        })
    }

    async fn connect(&self) -> Result<Connection, String> {
        let place = (self.host.as_str(), self.port);
        let fail = |e: std::io::Error| format!("no connection to {}: {e}", self.authority);
        let tcp = TcpStream::connect(place).await.map_err(fail)?;
        let _ = tcp.set_nodelay(true);
        let stream: Pin<Box<dyn Stream>> = match &self.tls {
            None => Box::pin(tcp),
            Some(tls) => {
                let name = ServerName::try_from(self.host.clone()).map_err(|e| e.to_string())?;
                Box::pin(tls.connect(name, tcp).await.map_err(fail)?)
            }
        };
        Ok(Connection {
            stream,
            buffer: BytesMut::new(),
        })
    }

    async fn exchange(&self, request: Request) -> Result<Exchange, String> {
        let deadline = Instant::now() + self.timeout;
        let bytes = self.serialize(&request);
        // A kept connection can close at any moment. Only requests that can
        // be repeated without harm take that risk.
        let idle = || self.idle.lock().expect("no panic while locked").pop();
        let kept = if request.method.is_safe() {
            idle()
        } else {
            None
        };
        if let Some(mut connection) = kept
            && let Ok(read) = self
                .round(&mut connection, &bytes, &request, deadline)
                .await
        {
            return Ok(self.finish(request, read, connection));
        }
        let connecting = timeout_at(deadline, self.connect()).await;
        let mut connection = connecting.map_err(|_| "connecting took too long".to_string())??;
        let read = self
            .round(&mut connection, &bytes, &request, deadline)
            .await?;
        Ok(self.finish(request, read, connection))
    }

    fn serialize(&self, request: &Request) -> Vec<u8> {
        let mut out = format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\n",
            request.method, request.target, self.authority
        )
        .into_bytes();
        for h in &request.headers {
            if let Some(value) = h.value.as_ref().filter(|_| h.name != header::HOST) {
                out.extend_from_slice(h.name.as_str().as_bytes());
                out.extend_from_slice(b": ");
                out.extend_from_slice(value.as_bytes());
                out.extend_from_slice(b"\r\n");
            }
        }
        if let Some(body) = &request.body {
            out.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
            out.extend_from_slice(body);
        } else {
            out.extend_from_slice(b"\r\n");
        }
        out
    }

    async fn round(
        &self,
        c: &mut Connection,
        bytes: &[u8],
        request: &Request,
        deadline: Instant,
    ) -> Result<Read, String> {
        let work = async {
            // A server may answer and close before it read everything.
            let sent = c.stream.write_all(bytes).await;
            let _ = c.stream.flush().await;
            let mut head = c.head().await.map_err(|e| match &sent {
                Err(sent) => format!("sending failed: {sent}"),
                Ok(()) => e,
            })?;
            while matches!(head.status, 100 | 102..=199) {
                head = c.head().await?;
            }
            c.body(head, &request.method, deadline).await
        };
        timeout_at(deadline, work)
            .await
            .map_err(|_| "the response took too long".to_string())?
    }

    fn finish(&self, request: Request, read: Read, connection: Connection) -> Exchange {
        if read.reusable && connection.buffer.is_empty() {
            self.idle
                .lock()
                .expect("no panic while locked")
                .push(connection);
        }
        let mut x = Exchange::new(
            Origin::Live,
            request.method,
            request.target,
            read.head.status,
        );
        x.secure = Some(self.secure);
        x.authority = Some(self.authority.clone());
        x.request_version = Some(Version::HTTP_11);
        x.response_version = Some(read.head.version);
        x.received = Some(SystemTime::now());
        x.request.headers = request.headers;
        x.request.body = request.body.map_or(Body::Empty, Body::from_bytes);
        x.response = Message {
            headers: read.head.headers,
            body: read.body,
            trailers: read.trailers,
        };
        x
    }
}

impl Transport for Client {
    fn send(&self, request: Request) -> BoxFuture<'_, Result<Exchange, String>> {
        Box::pin(self.exchange(request))
    }

    fn base(&self) -> Option<&str> {
        self.base.as_deref()
    }
}

fn tls() -> Result<TlsConnector, String> {
    // The other provider needs a C compiler and CMake to build.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier =
        rustls_platform_verifier::Verifier::new(provider.clone()).map_err(|e| e.to_string())?;
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(config)))
}

struct Head {
    status: u16,
    version: Version,
    headers: Headers,
}

struct Read {
    head: Head,
    body: Body,
    trailers: Headers,
    reusable: bool,
}

/// How the end of the content is found.
enum Framing {
    None,
    Chunked,
    Length(u64),
    Close,
}

impl Connection {
    /// Reads more; `false` at the end of the stream.
    async fn more(&mut self) -> Result<bool, String> {
        let n = self.stream.read_buf(&mut self.buffer).await;
        n.map(|n| n > 0).map_err(|e| format!("reading failed: {e}"))
    }

    async fn head(&mut self) -> Result<Head, String> {
        loop {
            if let Some((head, used)) = parse_head(&self.buffer)? {
                self.buffer.advance(used);
                return Ok(head);
            }
            if self.buffer.len() > MAX_HEAD {
                return Err("the header section of the response is too large".into());
            }
            if !self.more().await? {
                return Err(match self.buffer.is_empty() {
                    true => "the server closed the connection without a response".into(),
                    false => "the response ends within its header section".into(),
                });
            }
        }
    }

    async fn body(
        &mut self,
        head: Head,
        method: &Method,
        deadline: Instant,
    ) -> Result<Read, String> {
        let h = &head.headers;
        let bodiless = *method == Method::HEAD || matches!(head.status, 101 | 204 | 304);
        let framing = if bodiless {
            Framing::None
        } else if h.list_has(&header::TRANSFER_ENCODING, "chunked") {
            Framing::Chunked
        } else {
            h.get(&header::CONTENT_LENGTH)
                .and_then(grammar::digits)
                .map_or(Framing::Close, Framing::Length)
        };
        let keep = head.version == Version::HTTP_11
            && !h.list_has(&header::CONNECTION, "close")
            && head.status != 101;
        let mut kept = Kept::default();
        let (mut trailers, mut reusable) = (Headers::new(), keep);
        match framing {
            Framing::None => {
                // Whatever follows now was sent although it must not be.
                if self.buffer.is_empty() && keep {
                    let _ = tokio::time::timeout(STRAY, self.more()).await;
                }
                if head.status != 101 && !self.buffer.is_empty() {
                    kept.add(self.buffer.split().freeze());
                    reusable = false;
                }
            }
            Framing::Length(length) => {
                let mut left = length;
                while left > 0 {
                    if self.buffer.is_empty() && !self.more().await? {
                        reusable = false;
                        break;
                    }
                    let n = left.min(self.buffer.len() as u64);
                    kept.add(self.buffer.split_to(n as usize).freeze());
                    left -= n;
                }
                if !self.buffer.is_empty() {
                    kept.add(self.buffer.split().freeze());
                    reusable = false;
                }
            }
            Framing::Chunked => {
                loop {
                    let line = self.line().await?;
                    let size = line.split(';').next().unwrap_or_default().trim();
                    let size = u64::from_str_radix(size, 16)
                        .map_err(|_| "a chunk has no valid size".to_string())?;
                    if size == 0 {
                        break;
                    }
                    let mut left = size;
                    while left > 0 {
                        if self.buffer.is_empty() && !self.more().await? {
                            return Err("the content ends within a chunk".into());
                        }
                        let n = left.min(self.buffer.len() as u64);
                        kept.add(self.buffer.split_to(n as usize).freeze());
                        left -= n;
                    }
                    self.line().await?;
                }
                loop {
                    let line = self.line().await?;
                    if line.is_empty() {
                        break;
                    }
                    let Some((name, value)) = line.split_once(':') else {
                        continue;
                    };
                    if let (Ok(name), Ok(value)) = (
                        HeaderName::try_from(name),
                        HeaderValue::from_str(value.trim()),
                    ) {
                        trailers.push(name, value);
                    }
                }
            }
            Framing::Close => {
                reusable = false;
                // An endless stream still allows to judge its header section.
                let patience = deadline - Duration::from_millis(100).min(deadline - Instant::now());
                loop {
                    kept.add(self.buffer.split().freeze());
                    match timeout_at(patience, self.more()).await {
                        Ok(Ok(true)) => {}
                        Ok(_) => break,
                        Err(_) => {
                            kept.complete = false;
                            break;
                        }
                    }
                }
            }
        }
        Ok(Read {
            head,
            body: kept.into_body(),
            trailers,
            reusable,
        })
    }

    async fn line(&mut self) -> Result<String, String> {
        loop {
            if let Some(end) = self.buffer.iter().position(|b| *b == b'\n') {
                let line = self.buffer.split_to(end + 1);
                return Ok(String::from_utf8_lossy(&line)
                    .trim_end_matches(['\r', '\n'])
                    .to_string());
            }
            if self.buffer.len() > MAX_HEAD {
                return Err("a line of the chunked content is too long".into());
            }
            if !self.more().await? {
                return Err("the content ends too early".into());
            }
        }
    }
}

struct Kept {
    len: u64,
    bytes: BytesMut,
    complete: bool,
}

impl Default for Kept {
    fn default() -> Self {
        Self {
            len: 0,
            bytes: BytesMut::new(),
            complete: true,
        }
    }
}

impl Kept {
    fn add(&mut self, bytes: Bytes) {
        self.len += bytes.len() as u64;
        if self.bytes.len() + bytes.len() <= MAX_BODY {
            self.bytes.extend_from_slice(&bytes);
        }
    }

    fn into_body(self) -> Body {
        match (self.complete, self.len) {
            (true, 0) => Body::Empty,
            (false, 0) => Body::Unknown,
            (complete, len) => {
                let whole = complete && self.bytes.len() as u64 == len;
                Body::Some {
                    len: complete.then_some(len),
                    bytes: whole.then(|| self.bytes.freeze()),
                }
            }
        }
    }
}

fn parse_head(buffer: &[u8]) -> Result<Option<(Head, usize)>, String> {
    let mut fields = [httparse::EMPTY_HEADER; 256];
    let mut response = httparse::Response::new(&mut fields);
    let mut config = httparse::ParserConfig::default();
    config.allow_obsolete_multiline_headers_in_responses(true);
    config.allow_spaces_after_header_name_in_responses(true);
    let used = match config.parse_response(&mut response, buffer) {
        Ok(httparse::Status::Complete(used)) => used,
        Ok(httparse::Status::Partial) => return Ok(None),
        Err(e) => return Err(format!("the response is not valid HTTP/1.1: {e}")),
    };
    let mut headers = Headers::new();
    for field in response.headers.iter() {
        let value: Vec<u8> = field
            .value
            .iter()
            .map(|b| {
                if matches!(b, b'\r' | b'\n' | 0) {
                    b' '
                } else {
                    *b
                }
            })
            .collect();
        if let (Ok(name), Ok(value)) = (
            HeaderName::try_from(field.name),
            HeaderValue::from_bytes(&value),
        ) {
            headers.push(name, value);
        }
    }
    let version = if response.version == Some(0) {
        Version::HTTP_10
    } else {
        Version::HTTP_11
    };
    let status = response.code.unwrap_or(0);
    Ok(Some((
        Head {
            status,
            version,
            headers,
        },
        used,
    )))
}
