//! Runs Cassia rules in the three modes.
//!
//! [`lint`] looks at an API description, [`test()`] sends requests to an
//! application and [`analyze`] reads recorded traffic.

pub mod client;
mod probe;
mod sample;

use std::io::Read;
use std::sync::Arc;

use cassia_core::exchange::CLASS;
use cassia_core::model::{ApiModel, ParamPlace, StatusKey};
use cassia_core::{Body, Exchange, Origin, Report, Runner, Tally};
use http::{HeaderName, HeaderValue};

pub use probe::{BoxFuture, Options, Request, Transport, collect, test};

/// Checks an API description.
pub fn lint(model: &ApiModel, runner: &Runner, source: &str) -> Report {
    runner.finish(runner.check_all(&described(model)), source)
}

/// The exchanges an API description promises: one per described response.
pub fn described(model: &ApiModel) -> Vec<Exchange> {
    let mut all = Vec::with_capacity(model.responses.len());
    for (i, op) in model.operations.iter().enumerate() {
        let mut template = Exchange::new(Origin::Described, op.method.clone(), &*op.path, 0);
        template.operation = Some(i as u32);
        template.route = Some(op.path.clone());
        for p in &model.params[op.params.range()] {
            let (ParamPlace::Header, Ok(name)) = (p.place, HeaderName::try_from(p.name.as_str()))
            else {
                continue;
            };
            let text = p
                .example
                .as_ref()
                .and_then(|e| e.as_str().map(String::from).or(Some(e.to_string())));
            add(&mut template.request.headers, name, text.as_deref());
        }
        content(&mut template.request, model, op.request.range());
        if op.request != Default::default()
            && !op.request_required
            && template.request.body.bytes().is_none()
        {
            template.request.body = Body::Unknown;
        }
        for response in &model.responses[op.responses.range()] {
            let mut x = template.clone();
            x.status = match response.status {
                StatusKey::Code(code) => code,
                StatusKey::Class(class) => class * 100 + CLASS,
                StatusKey::Default => continue,
            };
            for h in &model.headers[response.headers.range()] {
                add(
                    &mut x.response.headers,
                    h.name.clone(),
                    h.example.as_deref(),
                );
            }
            content(&mut x.response, model, response.media.range());
            all.push(x);
        }
    }
    all
}

fn add(headers: &mut cassia_core::Headers, name: HeaderName, value: Option<&str>) {
    match value.and_then(|v| HeaderValue::from_str(v).ok()) {
        Some(value) => headers.push(name, value),
        None => headers.declare(name),
    }
}

fn content(message: &mut cassia_core::Message, model: &ApiModel, media: std::ops::Range<usize>) {
    let Some(first) = model
        .media
        .get(media)
        .and_then(|m| m.iter().find(|m| m.example.is_some()).or(m.first()))
    else {
        message.body = Body::Empty;
        return;
    };
    add(
        &mut message.headers,
        http::header::CONTENT_TYPE,
        Some(&first.media_type),
    );
    let json = first.media_type.contains("json");
    let bytes = first
        .example
        .as_ref()
        .filter(|_| json)
        .map(|e| e.to_string().into());
    message.body = Body::Some { len: None, bytes };
}

/// Checks recorded traffic from a HAR file.
pub fn analyze(
    input: impl Read + Send,
    model: Option<&Arc<ApiModel>>,
    runner: &Runner,
    source: &str,
) -> Result<Report, String> {
    let mut tally = Tally::default();
    let summary = cassia_har::read(input, |mut batch| {
        if let Some(model) = model {
            batch.iter_mut().for_each(|x| model.assign(x));
        }
        tally = std::mem::take(&mut tally).merge(runner.check_all(&batch));
    })?;
    let mut report = runner.finish(tally, source);
    if summary.skipped > 0 {
        report.notes.push(format!(
            "{} of {} entries are not HTTP or have no response; they were skipped.",
            summary.skipped, summary.entries
        ));
    }
    Ok(report)
}
