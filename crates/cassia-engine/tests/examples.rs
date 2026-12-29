//! Every rule is run on its own examples: directly, and in each mode it
//! supports through the real thing. That is an OpenAPI document for lint, a
//! HAR file for analyze and a server on a socket for test.

use std::io::Cursor;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use cassia_core::config::Config;
use cassia_core::rule::{Rule, RuleSet};
use cassia_core::{Body, Exchange, Mode, Origin, Report, Runner, example};
use cassia_engine::client::Client;
use cassia_engine::{Request, Transport};
use http::header;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn all() -> RuleSet {
    let mut set = cassia_rules_rfc9110::rules();
    set.extend(cassia_rules_hsts::rules());
    set.extend(cassia_rules_cookies::rules());
    set
}

/// Every mode, every example, whether it is a good one.
fn cases(mode: Mode) -> Vec<(Arc<dyn Rule>, String, bool)> {
    let mut cases = Vec::new();
    for rule in all().rules {
        let meta = rule.meta();
        if !meta.runs_in(mode) {
            continue;
        }
        assert!(
            !meta.good.is_empty() && !meta.bad.is_empty(),
            "{} has no examples",
            meta.id
        );
        let good = meta.good.iter().map(|e| (e.clone(), true));
        for (text, fine) in good.chain(meta.bad.iter().map(|e| (e.clone(), false))) {
            cases.push((rule.clone(), text, fine));
        }
    }
    cases
}

fn runner(rule: &Arc<dyn Rule>, mode: Mode) -> Runner {
    let mut set = RuleSet::new();
    set.rules.push(rule.clone());
    Runner::new(&set, mode, &Config::default())
}

fn judge(
    rule: &Arc<dyn Rule>,
    text: &str,
    fine: bool,
    report: &Report,
    failures: &mut Vec<String>,
) {
    if report.findings.is_empty() != fine {
        let word = if fine { "good" } else { "bad" };
        let found: Vec<_> = report.findings.iter().map(|f| &f.message).collect();
        failures.push(format!("{} {word} `{text}` → {found:?}", rule.meta().id));
    }
}

fn done(mode: Mode, count: usize, failures: Vec<String>) {
    assert!(count > 40, "only {count} examples");
    assert!(
        failures.is_empty(),
        "{mode:?}: {} of {count}:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn directly() {
    let origins = [
        (Mode::Lint, Origin::Described),
        (Mode::Test, Origin::Live),
        (Mode::Analyze, Origin::Recorded),
    ];
    for (mode, origin) in origins {
        let (cases, mut failures) = (cases(mode), Vec::new());
        for (rule, text, fine) in &cases {
            let runner = runner(rule, mode);
            let xs =
                example::parse(text, origin).unwrap_or_else(|e| panic!("{}: {e}", rule.meta().id));
            judge(
                rule,
                text,
                *fine,
                &runner.finish(runner.check_all(&xs), ""),
                &mut failures,
            );
        }
        done(mode, cases.len(), failures);
    }
}

fn openapi(x: &Exchange) -> Value {
    let text = |h: &cassia_core::Header| h.value.as_ref().unwrap().to_str().unwrap().to_string();
    let parameters: Vec<Value> = x
        .request
        .headers
        .iter()
        .map(|h| json!({"name": h.name.as_str(), "in": "header", "example": text(h), "schema": {"type": "string"}}))
        .collect();
    let headers: serde_json::Map<_, _> = x
        .response
        .headers
        .iter()
        .map(|h| {
            (
                h.name.to_string(),
                json!({"example": text(h), "schema": {"type": "string"}}),
            )
        })
        .collect();
    let content = |m: &cassia_core::Message| {
        let media = m.headers.get(&header::CONTENT_TYPE).unwrap_or("text/plain");
        json!({ media: {"schema": {"type": "string"}} })
    };
    let mut response = json!({"description": "", "headers": headers});
    if x.response.body.is_present() {
        response["content"] = content(&x.response);
    }
    let mut op = json!({"parameters": parameters, "responses": {x.status.to_string(): response}});
    if x.request.body.is_present() {
        op["requestBody"] = json!({"required": true, "content": content(&x.request)});
    }
    json!({"openapi": "3.1.0", "info": {"title": "", "version": ""},
           "paths": {x.path(): {x.method.as_str().to_ascii_lowercase(): op}}})
}

#[test]
fn in_a_description() {
    let (cases, mut failures) = (cases(Mode::Lint), Vec::new());
    for (rule, text, fine) in &cases {
        let xs = example::parse(text, Origin::Described).unwrap();
        assert_eq!(
            xs.len(),
            1,
            "a description has no sequence of exchanges: {text}"
        );
        let model = cassia_openapi::from_value(openapi(&xs[0])).unwrap().model;
        let report = cassia_engine::lint(&model, &runner(rule, Mode::Lint), "");
        judge(rule, text, *fine, &report, &mut failures);
    }
    done(Mode::Lint, cases.len(), failures);
}

#[test]
fn in_a_recording() {
    let (cases, mut failures) = (cases(Mode::Analyze), Vec::new());
    for (rule, text, fine) in &cases {
        let mut file = Cursor::new(Vec::new());
        let mut writer = cassia_har::Writer::new(&mut file).unwrap();
        for x in example::parse(text, Origin::Recorded).unwrap() {
            writer.write(&x).unwrap();
        }
        let input = file.into_inner();
        let report =
            cassia_engine::analyze(input.as_slice(), None, &runner(rule, Mode::Analyze), "")
                .unwrap();
        judge(rule, text, *fine, &report, &mut failures);
    }
    done(Mode::Analyze, cases.len(), failures);
}

/// The bytes of a response, sent exactly as the example says. A date keeps
/// its distance to the time of arrival.
fn wire(x: &Exchange) -> Vec<u8> {
    let mut out = format!("HTTP/1.1 {} x\r\n", x.status).into_bytes();
    let mut length = false;
    for h in &x.response.headers {
        let mut value = h.value.as_ref().unwrap().to_str().unwrap().to_string();
        if let (true, Some(received)) = (h.name == header::DATE, x.received) {
            let date = httpdate::parse_http_date(&value).unwrap();
            let shift = received.duration_since(date).unwrap_or_default();
            value = httpdate::fmt_http_date(SystemTime::now() - shift);
        }
        length |= h.name == header::CONTENT_LENGTH;
        out.extend(format!("{}: {value}\r\n", h.name).bytes());
    }
    let body = x.response.body.bytes().cloned().unwrap_or_default();
    if !x.response.trailers.is_empty() {
        out.extend(b"Transfer-Encoding: chunked\r\n\r\n");
        out.extend(format!("{:x}\r\n", body.len()).bytes());
        out.extend(&body);
        out.extend(b"\r\n0\r\n");
        for h in &x.response.trailers {
            out.extend(
                format!(
                    "{}: {}\r\n",
                    h.name,
                    h.value.as_ref().unwrap().to_str().unwrap()
                )
                .bytes(),
            );
        }
        out.extend(b"\r\n");
        return out;
    }
    if !length
        && x.response.body == Body::Empty
        && !matches!(x.status, 204 | 304 | 101)
        && x.method != "HEAD"
    {
        out.extend(b"Connection: close\r\n");
    }
    out.extend(b"\r\n");
    out.extend(&body);
    out
}

#[tokio::test(flavor = "multi_thread")]
async fn from_a_server() {
    let (cases, mut failures) = (cases(Mode::Test), Vec::new());
    for (rule, text, fine) in &cases {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let xs = example::parse(text, Origin::Live).unwrap();
        let responses: Vec<Vec<u8>> = xs.iter().map(wire).collect();
        tokio::spawn(async move {
            for response in responses {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buffer = vec![0; 65536];
                let _ = stream.read(&mut buffer).await.unwrap();
                stream.write_all(&response).await.unwrap();
                stream.shutdown().await.unwrap();
            }
        });
        let client = Client::new(&url, Duration::from_secs(5)).unwrap();
        let mut got = Vec::new();
        for x in xs {
            let body = x.request.body.bytes().cloned();
            let request = Request {
                method: x.method,
                target: x.target,
                headers: x.request.headers,
                body,
            };
            got.push(
                client
                    .send(request)
                    .await
                    .unwrap_or_else(|e| panic!("{text}: {e}")),
            );
        }
        // Whether TLS was used is all the raw server cannot show.
        for (x, original) in got
            .iter_mut()
            .zip(example::parse(text, Origin::Live).unwrap())
        {
            (x.secure, x.authority) = (original.secure, original.authority);
        }
        let runner = runner(rule, Mode::Test);
        judge(
            rule,
            text,
            *fine,
            &runner.finish(runner.check_all(&got), ""),
            &mut failures,
        );
    }
    done(Mode::Test, cases.len(), failures);
}

#[test]
fn ids_are_unique_and_explained() {
    let set = all();
    let mut ids: Vec<_> = set.metas().map(|m| m.id.clone()).collect();
    let count = ids.len();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), count);
    for meta in set.metas() {
        assert!(
            meta.url.starts_with("https://") && meta.summary.ends_with('.'),
            "{}",
            meta.id
        );
    }
}

/// Every requirement of the texts has a rule or a reason why it has none.
#[test]
fn requirements_are_covered() {
    for (name, set, requirements, coverage) in [
        (
            "rfc9110",
            cassia_rules_rfc9110::rules(),
            cassia_rules_rfc9110::REQUIREMENTS,
            cassia_rules_rfc9110::COVERAGE,
        ),
        (
            "hsts",
            cassia_rules_hsts::rules(),
            cassia_rules_hsts::REQUIREMENTS,
            cassia_rules_hsts::COVERAGE,
        ),
        (
            "cookies",
            cassia_rules_cookies::rules(),
            cassia_rules_cookies::REQUIREMENTS,
            cassia_rules_cookies::COVERAGE,
        ),
    ] {
        let known: Vec<&str> = requirements
            .lines()
            .filter_map(|l| l.split('\t').next())
            .collect();
        let covered: Vec<String> = set.metas().flat_map(|m| m.covers.clone()).collect();
        let lines = coverage
            .lines()
            .filter(|l| !l.is_empty() && !l.starts_with('#'));
        let explained: Vec<&str> = lines
            .map(|l| {
                let (id, reason) = l
                    .split_once('\t')
                    .unwrap_or_else(|| panic!("{name}: no reason in `{l}`"));
                assert!(!reason.is_empty() && reason != "todo", "{name} {id}");
                id
            })
            .collect();
        for id in covered
            .iter()
            .map(String::as_str)
            .chain(explained.iter().copied())
        {
            assert!(known.contains(&id), "{name}: there is no requirement {id}");
        }
        let both: Vec<_> = explained
            .iter()
            .filter(|id| covered.iter().any(|c| c == *id))
            .collect();
        assert!(
            both.is_empty(),
            "{name}: covered, but listed as not checkable: {both:?}"
        );
        let open: Vec<_> = known
            .iter()
            .filter(|id| !explained.contains(id) && !covered.iter().any(|c| c == **id))
            .collect();
        assert!(open.is_empty(), "{name}: {} open: {open:?}", open.len());
    }
}
