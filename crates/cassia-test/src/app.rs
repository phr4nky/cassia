//! Applications of different frameworks behind one interface.

use std::convert::Infallible;
use std::future::Future;
use std::marker::PhantomData;
use std::time::SystemTime;

use bytes::Bytes;
use cassia_core::{Body, Exchange, Headers, Origin};
use cassia_engine::{BoxFuture, Request, Transport};
use http::{Version, header};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Full};
use tower_service::Service;

/// Any error.
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// The content of a response.
pub type AppBody = UnsyncBoxBody<Bytes, BoxError>;

/// The authority of requests that do not use a connection.
const HOST: &str = "localhost";

/// An application that can be tested.
pub trait App: Clone + Send + Sync + 'static {
    /// Answers a request.
    fn call(
        &self,
        request: http::Request<Bytes>,
    ) -> impl Future<Output = Result<http::Response<AppBody>, BoxError>> + Send;
}

/// A tower service whose request content is a `B`.
pub struct Tower<S, B> {
    service: S,
    body: PhantomData<fn() -> B>,
}

impl<S, B> Tower<S, B> {
    /// Wraps a service.
    pub fn new(service: S) -> Self {
        Self {
            service,
            body: PhantomData,
        }
    }
}

impl<S: Clone, B> Clone for Tower<S, B> {
    fn clone(&self) -> Self {
        Self::new(self.service.clone())
    }
}

impl<S, B, R> App for Tower<S, B>
where
    S: Service<http::Request<B>, Response = http::Response<R>> + Clone + Send + Sync + 'static,
    S::Future: Send,
    S::Error: Into<BoxError>,
    B: From<Bytes> + Send + 'static,
    R: http_body::Body + Send + 'static,
    R::Data: Send,
    R::Error: Into<BoxError>,
{
    async fn call(
        &self,
        request: http::Request<Bytes>,
    ) -> Result<http::Response<AppBody>, BoxError> {
        let mut service = self.service.clone();
        std::future::poll_fn(|cx| service.poll_ready(cx))
            .await
            .map_err(Into::into)?;
        let response = service
            .call(request.map(B::from))
            .await
            .map_err(Into::into)?;
        Ok(response.map(boxed))
    }
}

/// Boxes content of any kind; its pieces become `Bytes`.
fn boxed<R>(body: R) -> AppBody
where
    R: http_body::Body + Send + 'static,
    R::Data: Send,
    R::Error: Into<BoxError>,
{
    use bytes::Buf;
    body.map_frame(|frame| frame.map_data(|mut data| data.copy_to_bytes(data.remaining())))
        .map_err(Into::into)
        .boxed_unsync()
}

/// A Phurax application.
#[cfg(feature = "phurax")]
#[derive(Clone)]
pub struct Phurax(pub phurax_http::Router);

#[cfg(feature = "phurax")]
impl App for Phurax {
    async fn call(
        &self,
        request: http::Request<Bytes>,
    ) -> Result<http::Response<AppBody>, BoxError> {
        let Ok(response) = self.0.clone().oneshot(request.map(Full::new)).await;
        Ok(response.map(boxed))
    }
}

/// Calls an application without a connection.
pub(crate) struct Direct<A>(pub A);

impl<A: App> Transport for Direct<A> {
    fn send(&self, request: Request) -> BoxFuture<'_, Result<Exchange, String>> {
        Box::pin(async move {
            let mut call = http::Request::builder()
                .method(request.method.clone())
                .uri(&request.target);
            call = call.header(header::HOST, HOST);
            for h in &request.headers {
                if let Some(value) = &h.value {
                    call = call.header(&h.name, value);
                }
            }
            let bytes = request.body.clone().unwrap_or_default();
            if request.body.is_some() {
                call = call.header(header::CONTENT_LENGTH, bytes.len());
            }
            let call = call.body(bytes).map_err(|e| e.to_string())?;
            let response = self
                .0
                .call(call)
                .await
                .map_err(|e| format!("the application failed: {e}"))?;
            let (parts, body) = response.into_parts();
            let content = body
                .collect()
                .await
                .map_err(|e| format!("the content failed: {e}"))?;
            let trailers = content.trailers().map(Headers::from).unwrap_or_default();

            let mut x = Exchange::new(
                Origin::InProcess,
                request.method,
                request.target,
                parts.status.as_u16(),
            );
            x.secure = Some(false);
            x.authority = Some(HOST.into());
            x.request_version = Some(Version::HTTP_11);
            x.response_version = Some(Version::HTTP_11);
            x.received = Some(SystemTime::now());
            x.request.headers = request.headers;
            x.request.body = request.body.map_or(Body::Empty, Body::from_bytes);
            x.response.headers = Headers::from(&parts.headers);
            x.response.body = Body::from_bytes(content.to_bytes());
            x.response.trailers = trailers;
            Ok(x)
        })
    }
}

/// A server on a free local port; it stops when this is dropped.
pub(crate) struct Server {
    pub url: String,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Serves an application with hyper, like frameworks do.
pub(crate) async fn serve<A: App>(app: A) -> Result<Server, String> {
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let url = format!(
        "http://{}",
        listener.local_addr().map_err(|e| e.to_string())?
    );
    let task = tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        while let Ok((stream, _)) = listener.accept().await {
            let app = app.clone();
            let service = service_fn(move |request: http::Request<hyper::body::Incoming>| {
                let app = app.clone();
                async move { Ok::<_, Infallible>(answer(&app, request).await) }
            });
            connections.spawn(async move {
                let connection = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service);
                let _ = connection.await;
            });
        }
    });
    Ok(Server { url, task })
}

async fn answer<A: App>(
    app: &A,
    request: http::Request<hyper::body::Incoming>,
) -> http::Response<AppBody> {
    let (parts, body) = request.into_parts();
    let bytes = body
        .collect()
        .await
        .map(|b| b.to_bytes())
        .unwrap_or_default();
    match app.call(http::Request::from_parts(parts, bytes)).await {
        Ok(response) => response,
        Err(e) => {
            let text = Full::new(Bytes::from(format!("the application failed: {e}")));
            let mut response = http::Response::new(boxed(text));
            *response.status_mut() = http::StatusCode::INTERNAL_SERVER_ERROR;
            response
        }
    }
}
