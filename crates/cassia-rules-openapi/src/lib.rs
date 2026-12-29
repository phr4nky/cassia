//! Cassia rules that compare exchanges with their OpenAPI description.
//!
//! In lint mode they check the examples in the description itself.

use std::sync::{Arc, OnceLock};

use cassia_core::grammar::{MediaType, media_type};
use cassia_core::model::{
    ApiModel, HeaderSpec, MediaSpec, Operation, ParamPlace, ResponseSpec, SchemaId, percent_decode,
};
use cassia_core::rule::{ALL, ANALYZE, Check, LINT, RuleDef, RuleSet, TRAFFIC, must, should};
use cassia_core::{Exchange, Message, redact};
use http::header::{
    CONTENT_TYPE, IF_MATCH, IF_MODIFIED_SINCE, IF_NONE_MATCH, IF_UNMODIFIED_SINCE, RANGE,
};
use http::{HeaderName, Method};
use jsonschema::Validator;
use serde_json::{Value, json};

/// Which direction content travels. Properties that are only for the other
/// one are not required.
#[derive(Clone, Copy, PartialEq)]
enum Way {
    Request,
    Response,
}

/// The description with its schemas, each compiled when first needed.
struct Checker {
    model: Arc<ApiModel>,
    compiled: Vec<[OnceLock<Option<Validator>>; 2]>,
}

impl Checker {
    fn new(model: Arc<ApiModel>) -> Self {
        let compiled = model.schemas.iter().map(|_| Default::default()).collect();
        Self { model, compiled }
    }

    fn validator(&self, id: SchemaId, way: Way) -> Option<&Validator> {
        let slot = &self.compiled[id.0 as usize][way as usize];
        slot.get_or_init(|| {
            let mut schema = self.model.bundle(id);
            relax(
                &mut schema,
                if way == Way::Request {
                    "readOnly"
                } else {
                    "writeOnly"
                },
            );
            jsonschema::validator_for(&schema).ok()
        })
        .as_ref()
    }

    /// Validates a value; the message never contains the value.
    fn validate(&self, id: SchemaId, way: Way, value: &Value) -> Check {
        let Some(validator) = self.validator(id, way) else {
            return Ok(());
        };
        match validator.iter_errors(value).next() {
            None => Ok(()),
            Some(e) => {
                // One message for all items of a list.
                let path: Vec<String> = e
                    .instance_path()
                    .to_string()
                    .split('/')
                    .map(|p| {
                        if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) {
                            "*".into()
                        } else {
                            p.to_string()
                        }
                    })
                    .collect();
                let path = path.join("/");
                let place = if path.is_empty() {
                    "the value".to_string()
                } else {
                    format!("`{path}`")
                };
                Err(format!("{place}: {}", e.masked()))
            }
        }
    }

    /// Validates a parameter or header, whose text can stand for a number,
    /// a boolean or a list.
    fn validate_text(&self, id: SchemaId, way: Way, text: &str) -> Check {
        let scalar = |s: &str| -> Value {
            match serde_json::from_str::<Value>(s) {
                Ok(v @ (Value::Number(_) | Value::Bool(_) | Value::Null)) => v,
                _ => Value::String(s.to_string()),
            }
        };
        let first = self.validate(id, way, &Value::String(text.to_string()));
        if first.is_ok() {
            return first;
        }
        let list: Vec<&str> = text.split(',').map(str::trim).collect();
        let others = [
            scalar(text),
            list.iter().map(|s| scalar(s)).collect(),
            list.iter().map(|s| json!(s)).collect(),
        ];
        let mut errors: Vec<_> = others.iter().map(|v| self.validate(id, way, v)).collect();
        if errors.iter().any(Result::is_ok) {
            return Ok(());
        }
        // The message about the number says more than the one about a string.
        if matches!(others[0], Value::String(_)) {
            first
        } else {
            errors.swap_remove(0)
        }
    }

    fn operation(&self, x: &Exchange) -> Option<&Operation> {
        self.model.operations.get(x.operation? as usize)
    }

    fn response(&self, x: &Exchange) -> Option<&ResponseSpec> {
        if x.is_described() && x.status % 100 == cassia_core::exchange::CLASS {
            let op = self.operation(x)?;
            let class = cassia_core::model::StatusKey::Class(x.status / 100);
            return self.model.responses[op.responses.range()]
                .iter()
                .find(|r| r.status == class);
        }
        self.model.response(self.operation(x)?, x.status)
    }

    fn headers(&self, x: &Exchange) -> &[HeaderSpec] {
        self.response(x)
            .map_or(&[], |r| &self.model.headers[r.headers.range()])
    }

    fn response_media(&self, x: &Exchange) -> &[MediaSpec] {
        self.response(x)
            .map_or(&[], |r| &self.model.media[r.media.range()])
    }

    fn body(&self, message: &Message, specs: &[MediaSpec], way: Way) -> Check {
        let media = message.headers.get(&CONTENT_TYPE).and_then(media_type);
        let (Some(media), Some(bytes)) = (media, message.body.bytes()) else {
            return Ok(());
        };
        let Some(schema) = best(specs, &media).and_then(|m| m.schema) else {
            return Ok(());
        };
        if !media.is_json() {
            return Ok(());
        }
        let encoded = message.headers.has(&http::header::CONTENT_ENCODING);
        match serde_json::from_slice(bytes) {
            Ok(value) => self.validate(schema, way, &value),
            // Compressed content was kept as it was sent.
            Err(_) if encoded => Ok(()),
            Err(_) => Err("the content is not valid JSON".into()),
        }
    }
}

/// Removes properties with this marker from the lists of required ones.
fn relax(value: &mut Value, marker: &str) {
    match value {
        Value::Object(map) => {
            let hidden: Vec<String> = map
                .get("properties")
                .and_then(Value::as_object)
                .into_iter()
                .flatten()
                .filter(|(_, p)| p[marker] == true)
                .map(|(name, _)| name.clone())
                .collect();
            if let Some(Value::Array(required)) = map.get_mut("required") {
                required.retain(|r| r.as_str().is_none_or(|r| !hidden.iter().any(|h| h == r)));
            }
            map.values_mut().for_each(|v| relax(v, marker));
        }
        Value::Array(all) => all.iter_mut().for_each(|v| relax(v, marker)),
        _ => {}
    }
}

/// The most specific description of a media type.
fn best<'a>(specs: &'a [MediaSpec], media: &MediaType<'_>) -> Option<&'a MediaSpec> {
    let fits = |spec: &&MediaSpec| -> Option<u8> {
        let (main, sub) = spec.media_type.split(';').next()?.trim().split_once('/')?;
        let same = |a: &str, b: &str| a.eq_ignore_ascii_case(b);
        match (main, sub) {
            _ if same(main, media.main) && same(sub, media.sub) => Some(3),
            (_, "*") if same(main, media.main) => Some(2),
            ("*", "*") => Some(1),
            _ => None,
        }
    };
    specs.iter().filter(|s| fits(s).is_some()).max_by_key(fits)
}

fn is_conditional(x: &Exchange) -> bool {
    let names = [
        IF_MATCH,
        IF_NONE_MATCH,
        IF_MODIFIED_SINCE,
        IF_UNMODIFIED_SINCE,
        RANGE,
    ];
    names.iter().any(|n| x.request.headers.has(n))
}

fn query<'a>(x: &'a Exchange, name: &'a str) -> impl Iterator<Item = String> + 'a {
    let query = x.target.split_once('?').map(|(_, q)| q).unwrap_or_default();
    query.split('&').filter_map(move |pair| {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        let decode = |s: &str| percent_decode(&s.replace('+', " "));
        (decode(key) == name).then(|| decode(value))
    })
}

fn source(rule: RuleDef) -> RuleDef {
    rule.source(
        "OpenAPI description",
        "https://spec.openapis.org/oas/latest.html",
    )
}

/// The rules for one API.
pub fn rules(model: Arc<ApiModel>) -> RuleSet {
    let checker = Arc::new(Checker::new(model));
    // Each rule holds the description.
    let with = |f: fn(&Checker, &Exchange) -> bool| {
        let c = checker.clone();
        move |x: &Exchange| f(&c, x)
    };
    let judge = |f: fn(&Checker, &Exchange) -> Check| {
        let c = checker.clone();
        move |x: &Exchange| f(&c, x)
    };
    [
        should(
            "openapi/undescribed-request",
            "Requests should be part of the API description.",
        )
        .client()
        .modes(ANALYZE)
        .when(|x| {
            // Every GET resource also has these, described or not.
            let general = [
                Method::HEAD,
                Method::OPTIONS,
                Method::TRACE,
                Method::CONNECT,
            ]
            .contains(&x.method);
            !general && !matches!(x.status, 404 | 405 | 501)
        })
        .check(|x| match (x.operation, &x.route) {
            (Some(_), _) => Ok(()),
            (None, Some(_)) => Err("the method is not described for this path".into()),
            (None, None) => Err("the path is not described".into()),
        }),
        must(
            "openapi/undescribed-status",
            "Responses must have a described status.",
        )
        .modes(TRAFFIC)
        .when(with(|c, x| {
            let negotiated = is_conditional(x) && matches!(x.status, 206 | 304 | 412 | 416);
            c.operation(x).is_some() && !negotiated
        }))
        .check(judge(|c, x| match c.response(x) {
            Some(_) => Ok(()),
            None => Err(format!("the status {} is not described", x.status)),
        })),
        must(
            "openapi/missing-header",
            "Responses must have all headers described as required.",
        )
        .modes(TRAFFIC)
        .when(with(|c, x| c.headers(x).iter().any(|h| h.required)))
        .check(judge(|c, x| {
            let missing = c
                .headers(x)
                .iter()
                .find(|h| h.required && !x.response.headers.has(&h.name));
            missing.map_or(Ok(()), |h| Err(format!("{} is missing", h.name)))
        })),
        must(
            "openapi/header-value",
            "Response headers must match their schema.",
        )
        .modes(ALL)
        .when(with(|c, x| {
            c.headers(x)
                .iter()
                .any(|h| h.schema.is_some() && x.response.headers.get(&h.name).is_some())
        }))
        .check(judge(|c, x| {
            for spec in c.headers(x) {
                let (Some(schema), Some(value)) = (spec.schema, x.response.headers.get(&spec.name))
                else {
                    continue;
                };
                // Hidden values would only cause false findings.
                if !redact::is_secret_header(&spec.name) {
                    c.validate_text(schema, Way::Response, value)
                        .map_err(|e| format!("{}: {e}", spec.name))?;
                }
            }
            Ok(())
        })),
        must(
            "openapi/undescribed-content",
            "Response content must have a described media type.",
        )
        .modes(TRAFFIC)
        .when(with(|c, x| {
            c.response(x).is_some()
                && x.response.body.is_present()
                && x.response.headers.has(&CONTENT_TYPE)
        }))
        .check(judge(|c, x| {
            let specs = c.response_media(x);
            if specs.is_empty() {
                return Err("the response has content, but none is described".into());
            }
            let value = x.response.headers.get(&CONTENT_TYPE).unwrap_or_default();
            let Some(media) = media_type(value) else {
                return Ok(());
            };
            let partial = x.status == 206 && media.is("multipart", "byteranges");
            match best(specs, &media) {
                Some(_) => Ok(()),
                None if partial => Ok(()),
                None => Err(format!("{}/{} is not described", media.main, media.sub)),
            }
        })),
        must(
            "openapi/response-content",
            "JSON in responses must match its schema.",
        )
        .modes(ALL)
        // A part of JSON is not JSON.
        .when(with(|c, x| {
            x.status != 206 && x.response.body.bytes().is_some() && !c.response_media(x).is_empty()
        }))
        .check(judge(|c, x| {
            c.body(&x.response, c.response_media(x), Way::Response)
        })),
        must(
            "openapi/request-content",
            "Content of requests must match its description.",
        )
        .client()
        .modes(LINT | ANALYZE)
        // The server already refused what is wrong.
        .when(with(|c, x| c.operation(x).is_some() && !x.class(4)))
        .check(judge(|c, x| {
            let Some(op) = c.operation(x) else {
                return Ok(());
            };
            if op.request_required && x.request.body.is_empty() {
                return Err("the content is missing".into());
            }
            c.body(&x.request, &c.model.media[op.request.range()], Way::Request)
        })),
        must(
            "openapi/request-parameter",
            "Parameters of requests must match their description.",
        )
        .client()
        .modes(LINT | ANALYZE)
        .when(with(|c, x| c.operation(x).is_some() && !x.class(4)))
        .check(judge(parameters)),
    ]
    .into_iter()
    .map(source)
    .collect()
}

fn parameters(c: &Checker, x: &Exchange) -> Check {
    let Some(op) = c.operation(x) else {
        return Ok(());
    };
    for p in &c.model.params[op.params.range()] {
        let values: Vec<String> = match p.place {
            _ if x.is_described() => {
                let text = |v: &Value| v.as_str().map_or_else(|| v.to_string(), String::from);
                // Objects and lists have many styles; only judge the rest.
                p.example
                    .iter()
                    .filter(|e| !e.is_object() && !e.is_array())
                    .map(text)
                    .collect()
            }
            ParamPlace::Query => query(x, &p.name).collect(),
            ParamPlace::Header => {
                let Ok(name) = HeaderName::try_from(p.name.as_str()) else {
                    continue;
                };
                if redact::is_secret_header(&name) {
                    continue;
                }
                x.request.headers.values(&name).map(String::from).collect()
            }
            ParamPlace::Path => path_value(&op.path, x.path(), &p.name)
                .into_iter()
                .collect(),
            // Cookies are hidden in recordings.
            ParamPlace::Cookie => continue,
        };
        let place = match p.place {
            ParamPlace::Path => "path",
            ParamPlace::Query => "query",
            ParamPlace::Header => "header",
            ParamPlace::Cookie => "cookie",
        };
        let object = p
            .schema
            .is_some_and(|s| c.model.schemas[s.0 as usize]["type"] == "object");
        if values.is_empty() && p.required && !x.is_described() && !object {
            return Err(format!("the {place} parameter `{}` is missing", p.name));
        }
        let (Some(schema), false) = (p.schema, redact::is_secret_name(&p.name) || object) else {
            continue;
        };
        let whole = values.join(",");
        c.validate_or_skip(schema, &whole, values.is_empty())
            .map_err(|e| format!("the {place} parameter `{}`: {e}", p.name))?;
    }
    Ok(())
}

impl Checker {
    fn validate_or_skip(&self, id: SchemaId, text: &str, skip: bool) -> Check {
        if skip {
            Ok(())
        } else {
            self.validate_text(id, Way::Request, text)
        }
    }
}

fn path_value(template: &str, path: &str, name: &str) -> Option<String> {
    let mark = format!("{{{name}}}");
    let (segment, value) = template
        .split('/')
        .zip(path.split('/'))
        .find(|(t, _)| t.contains(&mark))?;
    let (before, after) = segment.split_once(&mark)?;
    if before.contains('{') || after.contains('{') {
        return None;
    }
    Some(percent_decode(
        value.strip_prefix(before)?.strip_suffix(after)?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use cassia_core::config::Config;
    use cassia_core::{Mode, Origin, Report, Runner, example};

    const SPEC: &str = r##"
openapi: 3.1.0
info: { title: T, version: "1" }
paths:
  /items/{id}:
    get:
      parameters:
        - { name: id, in: path, required: true, schema: { type: integer } }
        - { name: size, in: query, required: true, schema: { type: string, enum: [s, m] } }
      responses:
        "200":
          description: ok
          headers:
            X-Left: { required: true, schema: { type: integer, minimum: 0 } }
          content:
            application/json: { schema: { $ref: "#/components/schemas/Item" } }
        4XX: { description: bad }
  /items:
    post:
      requestBody:
        required: true
        content:
          application/json: { schema: { $ref: "#/components/schemas/Item" } }
      responses:
        "201": { description: ok }
components:
  schemas:
    Item:
      type: object
      required: [id, name, secret]
      properties:
        id: { type: integer, readOnly: true }
        name: { type: string }
        secret: { type: string, writeOnly: true }
        tags: { type: array, items: { type: string } }
"##;

    fn run(text: &str) -> Report {
        let model = Arc::new(cassia_openapi::parse(SPEC).unwrap().model);
        let runner = Runner::new(&rules(model.clone()), Mode::Analyze, &Config::default());
        let mut xs = example::parse(text, Origin::Recorded).unwrap();
        xs.iter_mut().for_each(|x| model.assign(x));
        runner.finish(runner.check_all(&xs), "t")
    }

    #[test]
    fn accepts_what_is_described() {
        let report = run(
            "GET /items/1?size=s => 200 | X-Left: 3 | Content-Type: application/json || {\"id\": 1, \"name\": \"a\"} \
             && GET /items/x => 404 \
             && HEAD /items/1 => 200 \
             && POST /items | Content-Type: application/json || {\"name\": \"a\", \"secret\": \"b\"} => 201",
        );
        assert_eq!(report.findings, []);
    }

    #[test]
    fn finds_each_deviation() {
        let ok = "X-Left: 3 | Content-Type: application/json || {\"id\": 1, \"name\": \"a\"}";
        for (rule, text) in [
            ("undescribed-request", "GET /other => 200".to_string()),
            ("undescribed-request", "PUT /items => 200".to_string()),
            (
                "undescribed-status",
                "GET /items/1?size=s => 500".to_string(),
            ),
            ("missing-header", "GET /items/1?size=s => 200".to_string()),
            (
                "header-value",
                format!(
                    "GET /items/1?size=s => 200 | {}",
                    ok.replace("Left: 3", "Left: -1")
                ),
            ),
            (
                "undescribed-content",
                "GET /items/1?size=s => 200 | X-Left: 1 | Content-Type: text/html || a".to_string(),
            ),
            (
                "undescribed-content",
                "GET /items/1?size=s => 404 | Content-Type: text/html || a".to_string(),
            ),
            (
                "response-content",
                format!("GET /items/1?size=s => 200 | {}", ok.replace("\"a\"", "5")),
            ),
            (
                "response-content",
                format!("GET /items/1?size=s => 200 | {}", ok.replace('}', "")),
            ),
            ("request-content", "POST /items => 201".to_string()),
            (
                "request-content",
                "POST /items | Content-Type: application/json || {\"name\": \"a\"} => 201"
                    .to_string(),
            ),
            ("request-parameter", format!("GET /items/1 => 200 | {ok}")),
            (
                "request-parameter",
                format!("GET /items/1?size=xl => 200 | {ok}"),
            ),
            (
                "request-parameter",
                format!("GET /items/x?size=s => 200 | {ok}"),
            ),
        ] {
            let report = run(&text);
            let found: Vec<_> = report.findings.iter().map(|f| f.rule.as_str()).collect();
            assert_eq!(found, [format!("openapi/{rule}")], "{text}");
        }
    }

    #[test]
    fn messages_do_not_repeat_values() {
        let report = run(
            "GET /items/1?size=s => 200 | X-Left: 1 | Content-Type: application/json || {\"id\": 1, \"name\": \"a\", \"tags\": [\"x\", 987654]}",
        );
        let message = &report.findings[0].message;
        assert!(
            message.contains("/tags/*") && !message.contains("987654"),
            "{message}"
        );
    }
}
