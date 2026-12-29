//! Sends requests that show how an application behaves.

use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use bytes::Bytes;
use cassia_core::model::{ApiModel, Operation, ParamPlace};
use cassia_core::{Exchange, Headers, Report, Runner};
use http::header::{
    ACCEPT, ACCEPT_ENCODING, ACCEPT_RANGES, CONTENT_TYPE, COOKIE, ETAG, IF_MODIFIED_SINCE,
    IF_NONE_MATCH, IF_RANGE, LAST_MODIFIED, RANGE, USER_AGENT,
};
use http::{HeaderName, HeaderValue, Method};
use serde_json::Value;
use tokio::sync::Semaphore;

use crate::sample::sample;

/// A boxed future.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A request to send.
#[derive(Clone, Debug)]
pub struct Request {
    /// The method.
    pub method: Method,
    /// Path and query.
    pub target: String,
    /// All fields except `Host` and `Content-Length`.
    pub headers: Headers,
    /// The content.
    pub body: Option<Bytes>,
}

/// Something that answers requests: a server or an application in this
/// process.
pub trait Transport: Send + Sync {
    /// Sends a request and returns it with its response.
    fn send(&self, request: Request) -> BoxFuture<'_, Result<Exchange, String>>;

    /// A path that replaces the one of the described server.
    fn base(&self) -> Option<&str> {
        None
    }
}

/// How to test.
#[derive(Clone, Debug)]
pub struct Options {
    /// Also send requests that may change data.
    pub allow_writes: bool,
    /// Requests at the same time.
    pub concurrency: usize,
    /// Fields to add to each request.
    pub headers: Headers,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            allow_writes: false,
            concurrency: 8,
            headers: Headers::new(),
        }
    }
}

/// Tests an application against its description.
pub async fn test(
    model: &Arc<ApiModel>,
    transport: Arc<dyn Transport>,
    runner: &Runner,
    options: &Options,
    source: &str,
) -> Result<Report, String> {
    let (exchanges, notes, problems) = collect(model, transport, options).await?;
    let mut tally = runner.check_all(&exchanges);
    problems.into_iter().for_each(|p| tally.problem(p));
    let mut report = runner.finish(tally, source);
    report.notes.extend(notes);
    Ok(report)
}

/// Sends the requests and returns the exchanges with notes and problems.
pub async fn collect(
    model: &Arc<ApiModel>,
    transport: Arc<dyn Transport>,
    options: &Options,
) -> Result<(Vec<Exchange>, Vec<String>, Vec<String>), String> {
    let slots = Arc::new(Semaphore::new(options.concurrency.max(1)));
    let mut reads = Vec::new();
    let mut writes = Vec::new();
    let mut skipped = 0;
    for (i, op) in model.operations.iter().enumerate() {
        match (is_read(&op.method), options.allow_writes) {
            (true, _) => reads.push(i),
            (false, true) => writes.push(i),
            (false, false) => skipped += 1,
        }
    }
    let mut tasks = Vec::new();
    let mut paths = HashSet::new();
    for i in reads {
        let job = Job {
            model: model.clone(),
            transport: transport.clone(),
            options: options.clone(),
            slots: slots.clone(),
            op: i,
        };
        let first = paths.insert(model.operations[i].path.clone());
        tasks.push(tokio::spawn(async move { job.read(first).await }));
    }
    let (mut exchanges, mut problems, mut total) = (Vec::new(), Vec::new(), 0);
    let mut take = |results: Vec<Result<Exchange, String>>| {
        for result in results {
            total += 1;
            match result {
                Ok(x) => exchanges.push(x),
                Err(e) => problems.push(e),
            }
        }
    };
    for task in tasks {
        take(task.await.map_err(|e| e.to_string())?);
    }
    // One after the other: make, change, remove.
    writes.sort_by_key(|i| match model.operations[*i].method.as_str() {
        "POST" => 0,
        "PUT" => 1,
        "PATCH" => 2,
        "DELETE" => 4,
        _ => 3,
    });
    for (n, i) in writes.into_iter().enumerate() {
        let job = Job {
            model: model.clone(),
            transport: transport.clone(),
            options: options.clone(),
            slots: slots.clone(),
            op: i,
        };
        take(job.write(n == 0).await);
    }
    if exchanges.is_empty() && !problems.is_empty() {
        return Err(problems.swap_remove(0));
    }
    let mut notes = Vec::new();
    if skipped > 0 {
        notes.push(format!("{skipped} operations that may change data were not tested; allow writes to include them."));
    }
    if total == 0 {
        notes.push("Nothing was sent.".into());
    }
    let lost: Vec<String> = exchanges
        .iter()
        .filter(|x| x.status == 404 && x.operation.is_some())
        .filter_map(|x| x.route.as_ref().filter(|r| r.contains('{')))
        .map(|r| r.to_string())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    if !lost.is_empty() {
        notes.push(format!(
            "The made-up parameters led to 404. Add examples to the description to test more: {}",
            lost.join(", ")
        ));
    }
    for (i, x) in exchanges.iter_mut().enumerate() {
        x.position = Some(i as u64);
    }
    problems.sort();
    problems.dedup();
    Ok((exchanges, notes, problems))
}

fn is_read(method: &Method) -> bool {
    [Method::GET, Method::HEAD, Method::OPTIONS].contains(method)
}

struct Job {
    model: Arc<ApiModel>,
    transport: Arc<dyn Transport>,
    options: Options,
    slots: Arc<Semaphore>,
    op: usize,
}

impl Job {
    fn operation(&self) -> &Operation {
        &self.model.operations[self.op]
    }

    async fn send(&self, request: Request) -> Result<Exchange, String> {
        let _slot = self.slots.acquire().await.map_err(|e| e.to_string())?;
        let (method, op) = (request.method.clone(), self.operation());
        let answer = self.transport.send(request).await;
        let mut x = answer.map_err(|e| format!("{method} {}: {e}", op.path))?;
        x.route = Some(op.path.clone());
        x.operation = (x.method == op.method).then_some(self.op as u32);
        Ok(x)
    }

    async fn read(self, first: bool) -> Vec<Result<Exchange, String>> {
        let request = self.request();
        let base = match self.send(request.clone()).await {
            Ok(x) => x,
            // Without an answer the other requests make no sense.
            Err(e) => return vec![Err(e)],
        };
        let mut more = Vec::new();
        if first && request.method != Method::OPTIONS {
            more.push(Request {
                method: Method::OPTIONS,
                ..request.clone()
            });
        }
        if request.method == Method::GET {
            more.extend(probes(&request, &base));
        }
        let mut all = vec![Ok(base)];
        for request in more {
            all.push(self.send(request).await);
        }
        all
    }

    async fn write(self, first: bool) -> Vec<Result<Exchange, String>> {
        let request = self.request();
        let mut all = Vec::new();
        if first {
            // Nobody knows what these do, so they count as writes.
            for method in ["CASSIA", "TRACE"] {
                let method = method.parse().expect("a token");
                let headers = request.headers.iter().filter(|h| {
                    !cassia_core::redact::is_secret_header(&h.name) && h.name != CONTENT_TYPE
                });
                let mut plain = Headers::new();
                headers.for_each(|h| {
                    h.value
                        .iter()
                        .for_each(|v| plain.push(h.name.clone(), v.clone()))
                });
                all.push(
                    self.send(Request {
                        method,
                        target: request.target.clone(),
                        headers: plain,
                        body: None,
                    })
                    .await,
                );
            }
        }
        all.push(self.send(request).await);
        all
    }

    /// A request that fits the description.
    fn request(&self) -> Request {
        let (model, op) = (&self.model, self.operation());
        let mut path = op.path.to_string();
        if let Some(base) = self.transport.base() {
            path = format!("{base}{}", path.strip_prefix(&model.base).unwrap_or(&path));
        }
        let mut headers = Headers::new();
        headers.push(
            USER_AGENT,
            HeaderValue::from_static(concat!("cassia/", env!("CARGO_PKG_VERSION"))),
        );
        headers.push(ACCEPT, HeaderValue::from_static("*/*"));
        let (mut query, mut cookies) = (Vec::new(), Vec::new());
        for p in &model.params[op.params.range()] {
            let value = match (&p.example, p.schema) {
                (Some(example), _) => example.clone(),
                (None, _) if !p.required => continue,
                (None, Some(schema)) => sample(model, schema),
                (None, None) => Value::from("cassia"),
            };
            match p.place {
                ParamPlace::Path => {
                    path = path.replace(&format!("{{{}}}", p.name), &escape(&plain(&value)))
                }
                ParamPlace::Query => match &value {
                    Value::Array(all) => {
                        query.extend(all.iter().map(|v| (p.name.clone(), plain(v))))
                    }
                    Value::Object(all) => {
                        query.extend(all.iter().map(|(k, v)| (k.clone(), plain(v))))
                    }
                    v => query.push((p.name.clone(), plain(v))),
                },
                ParamPlace::Header => {
                    if let (Ok(name), Ok(value)) = (
                        HeaderName::try_from(p.name.as_str()),
                        HeaderValue::from_str(&plain(&value)),
                    ) && !self.options.headers.has(&name)
                    {
                        headers.push(name, value);
                    }
                }
                ParamPlace::Cookie => {
                    cookies.push(format!("{}={}", p.name, escape(&plain(&value))))
                }
            }
        }
        if !cookies.is_empty()
            && let Ok(value) = HeaderValue::from_str(&cookies.join("; "))
        {
            headers.push(COOKIE, value);
        }
        let mut target = path;
        for (i, (name, value)) in query.iter().enumerate() {
            target.push(if i == 0 { '?' } else { '&' });
            target.push_str(&format!("{}={}", escape(name), escape(value)));
        }
        let media = &model.media[op.request.range()];
        let json = media.iter().find(|m| m.media_type.contains("json"));
        let body = json.or(media.first()).map(|m| {
            let value = m
                .example
                .clone()
                .or(m.schema.map(|s| sample(model, s)))
                .unwrap_or_default();
            let media = if m.media_type.contains('*') {
                "application/octet-stream"
            } else {
                &m.media_type
            };
            if let Ok(value) = HeaderValue::from_str(media) {
                headers.push(CONTENT_TYPE, value);
            }
            let form = m
                .media_type
                .starts_with("application/x-www-form-urlencoded");
            Bytes::from(match &value {
                Value::Object(all) if form => {
                    let pair =
                        |(k, v): (&String, &Value)| format!("{}={}", escape(k), escape(&plain(v)));
                    all.iter().map(pair).collect::<Vec<_>>().join("&")
                }
                Value::String(s) if !m.media_type.contains("json") => s.clone(),
                v => v.to_string(),
            })
        });
        for h in &self.options.headers {
            if let Some(value) = &h.value {
                headers.push(h.name.clone(), value.clone());
            }
        }
        Request {
            method: op.method.clone(),
            target,
            headers,
            body,
        }
    }
}

/// Variations of a GET request that depend on how it was answered.
fn probes(request: &Request, answer: &Exchange) -> Vec<Request> {
    let mut all = vec![Request {
        method: Method::HEAD,
        ..request.clone()
    }];
    if answer.status != 200 {
        return all;
    }
    let mut with = |fields: &[(HeaderName, &str)]| {
        let mut new = request.clone();
        for (name, value) in fields {
            if let Ok(value) = HeaderValue::from_str(value) {
                new.headers.push(name.clone(), value);
            }
        }
        all.push(new);
    };
    let h = &answer.response.headers;
    if let Some(tag) = h.get(&ETAG) {
        with(&[(IF_NONE_MATCH, tag)]);
        with(&[(IF_NONE_MATCH, "\"cassia\"")]);
        with(&[(RANGE, "bytes=0-0"), (IF_RANGE, "\"cassia\"")]);
    }
    if let Some(date) = h.get(&LAST_MODIFIED) {
        with(&[(IF_MODIFIED_SINCE, date)]);
        with(&[(IF_MODIFIED_SINCE, "cassia")]);
    }
    with(&[(RANGE, "bytes=0-0")]);
    if h.list_has(&ACCEPT_RANGES, "bytes") {
        with(&[(RANGE, "bytes=0-0, 2-2")]);
        with(&[(RANGE, "bytes=999999999999-")]);
    }
    with(&[(RANGE, "cassia=0-0")]);
    with(&[(ACCEPT_ENCODING, "identity")]);
    all
}

fn plain(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        Value::Array(all) => all.iter().map(plain).collect::<Vec<_>>().join(","),
        v => v.to_string(),
    }
}

fn escape(s: &str) -> String {
    let one = |b: u8| match b {
        b if b.is_ascii_alphanumeric() || b"-._~".contains(&b) => (b as char).to_string(),
        b => format!("%{b:02X}"),
    };
    s.bytes().map(one).collect()
}
