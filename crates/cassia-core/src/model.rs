//! A compact model of an API description.
//!
//! Everything lies in flat arrays; items refer to each other by [`Span`]s
//! and indices, so walking a large description touches little memory.

use std::collections::HashMap;
use std::ops::Range;
use std::sync::Arc;

use http::{HeaderName, Method};
use serde_json::Value;

/// A run of items in one of the model's arrays.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Span {
    /// First index.
    pub start: u32,
    /// Index after the last.
    pub end: u32,
}

impl Span {
    /// The indices as a range for slicing.
    pub fn range(self) -> Range<usize> {
        self.start as usize..self.end as usize
    }
}

/// Index of a schema in [`ApiModel::schemas`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SchemaId(pub u32);

/// Where a parameter goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParamPlace {
    /// Part of the path.
    Path,
    /// Part of the query.
    Query,
    /// A header field.
    Header,
    /// A cookie.
    Cookie,
}

/// A request parameter.
#[derive(Clone, Debug)]
pub struct Parameter {
    /// Its name.
    pub name: String,
    /// Where it goes.
    pub place: ParamPlace,
    /// Whether every request needs it.
    pub required: bool,
    /// Its schema.
    pub schema: Option<SchemaId>,
    /// An example value.
    pub example: Option<Value>,
}

/// Which status codes a response describes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatusKey {
    /// One status code.
    Code(u16),
    /// A class such as `4XX`, stored as 4.
    Class(u16),
    /// All codes without an own entry.
    Default,
}

/// A described response.
#[derive(Clone, Debug)]
pub struct ResponseSpec {
    /// The codes it describes.
    pub status: StatusKey,
    /// Its headers in [`ApiModel::headers`].
    pub headers: Span,
    /// Its content in [`ApiModel::media`].
    pub media: Span,
}

/// A described response header.
#[derive(Clone, Debug)]
pub struct HeaderSpec {
    /// The field name.
    pub name: HeaderName,
    /// Whether every such response has it.
    pub required: bool,
    /// Its schema.
    pub schema: Option<SchemaId>,
    /// An example or constant value.
    pub example: Option<String>,
}

/// Content of a request or response in one media type.
#[derive(Clone, Debug)]
pub struct MediaSpec {
    /// The media type or range.
    pub media_type: String,
    /// The schema of the content.
    pub schema: Option<SchemaId>,
    /// Example content.
    pub example: Option<Value>,
}

/// One method on one path.
#[derive(Clone, Debug)]
pub struct Operation {
    /// Its method.
    pub method: Method,
    /// The path template, including the server's base path.
    pub path: Arc<str>,
    /// Its name in the description.
    pub id: Option<String>,
    /// Parameters in [`ApiModel::params`].
    pub params: Span,
    /// Request content in [`ApiModel::media`].
    pub request: Span,
    /// Whether requests must have content.
    pub request_required: bool,
    /// Responses in [`ApiModel::responses`].
    pub responses: Span,
    /// Whether it needs credentials.
    pub secured: bool,
}

/// An API description.
#[derive(Clone, Debug, Default)]
pub struct ApiModel {
    /// The API's name.
    pub title: String,
    /// First server URL, if it is absolute.
    pub server: Option<String>,
    /// Path of that URL, which all operation paths start with.
    pub base: String,
    /// All operations.
    pub operations: Vec<Operation>,
    /// All parameters.
    pub params: Vec<Parameter>,
    /// All responses.
    pub responses: Vec<ResponseSpec>,
    /// All response headers.
    pub headers: Vec<HeaderSpec>,
    /// All request and response content.
    pub media: Vec<MediaSpec>,
    /// All schemas, not yet made self-contained.
    pub schemas: Vec<Value>,
    /// The document that `$ref`s in schemas point into.
    pub root: Arc<Value>,
    index: PathIndex,
}

#[derive(Clone, Debug, Default)]
struct PathIndex {
    /// Paths without parameters.
    fixed: HashMap<Arc<str>, Vec<u32>>,
    /// Paths with parameters, by number of segments.
    templates: HashMap<usize, Vec<u32>>,
}

impl ApiModel {
    /// Builds the lookup table; call it after changing the operations.
    pub fn reindex(&mut self) {
        let mut index = PathIndex::default();
        for (i, op) in self.operations.iter().enumerate() {
            let i = i as u32;
            if op.path.contains('{') {
                let segments = op.path.split('/').count();
                index.templates.entry(segments).or_default().push(i);
            } else {
                index.fixed.entry(op.path.clone()).or_default().push(i);
            }
        }
        // More fixed segments first, so `/users/me` style paths win.
        for ids in index.templates.values_mut() {
            ids.sort_by_key(|i| {
                let path = &self.operations[*i as usize].path;
                path.split('/').filter(|s| s.contains('{')).count()
            });
        }
        self.index = index;
    }

    /// The operations whose path matches, best match first.
    pub fn at_path<'a>(&'a self, path: &'a str) -> impl Iterator<Item = u32> + 'a {
        let fixed = self.index.fixed.get(path).into_iter().flatten().copied();
        let segments = path.split('/').count();
        let templates = self.index.templates.get(&segments).into_iter().flatten();
        let matches = move |i: &&u32| template_matches(&self.operations[**i as usize].path, path);
        fixed.chain(templates.filter(matches).copied())
    }

    /// The operation for a request.
    pub fn find(&self, method: &Method, path: &str) -> Option<u32> {
        let same = |i: &u32| self.operations[*i as usize].method == *method;
        self.at_path(path).find(same)
    }

    /// The described response for a status code.
    pub fn response(&self, op: &Operation, status: u16) -> Option<&ResponseSpec> {
        let all = &self.responses[op.responses.range()];
        let by = |key: StatusKey| all.iter().find(|r| r.status == key);
        by(StatusKey::Code(status))
            .or_else(|| by(StatusKey::Class(status / 100)))
            .or_else(|| by(StatusKey::Default))
    }

    /// Sets operation and route of an exchange.
    pub fn assign(&self, x: &mut crate::Exchange) {
        x.operation = self.find(&x.method, x.path());
        let op = x.operation.or_else(|| self.at_path(x.path()).next());
        x.route = op.map(|op| self.operations[op as usize].path.clone());
    }

    /// A schema with everything it refers to included under `$defs`, so it
    /// can be compiled on its own.
    pub fn bundle(&self, id: SchemaId) -> Value {
        let mut defs: Vec<(String, Option<Value>)> = Vec::new();
        let mut schema = self.schemas[id.0 as usize].clone();
        self.collect(&mut schema, &mut defs);
        let mut at = 0;
        while at < defs.len() {
            let pointer = defs[at].0.clone();
            let mut target = self
                .root
                .pointer(&pointer)
                .cloned()
                .unwrap_or(Value::Bool(true));
            self.collect(&mut target, &mut defs);
            defs[at].1 = Some(target);
            at += 1;
        }
        if defs.is_empty() {
            return schema;
        }
        let defs: serde_json::Map<_, _> = defs
            .into_iter()
            .enumerate()
            .map(|(i, (_, v))| (format!("s{i}"), v.unwrap_or(Value::Bool(true))))
            .collect();
        serde_json::json!({ "allOf": [schema], "$defs": defs })
    }

    fn collect(&self, value: &mut Value, defs: &mut Vec<(String, Option<Value>)>) {
        match value {
            Value::Object(map) => {
                if let Some(Value::String(r)) = map.get_mut("$ref")
                    && let Some(pointer) = r.strip_prefix('#')
                {
                    let pointer = percent_decode(pointer);
                    let at = defs.iter().position(|(p, _)| *p == pointer);
                    let at = at.unwrap_or_else(|| {
                        defs.push((pointer, None));
                        defs.len() - 1
                    });
                    *r = format!("#/$defs/s{at}");
                }
                // Examples can hold anything, also something like a `$ref`.
                for (key, value) in map.iter_mut() {
                    if !matches!(
                        key.as_str(),
                        "example" | "examples" | "const" | "enum" | "default"
                    ) {
                        self.collect(value, defs);
                    }
                }
            }
            Value::Array(all) => all.iter_mut().for_each(|v| self.collect(v, defs)),
            _ => {}
        }
    }
}

fn template_matches(template: &str, path: &str) -> bool {
    let (mut a, mut b) = (template.split('/'), path.split('/'));
    loop {
        match (a.next(), b.next()) {
            (None, None) => return true,
            (Some(t), Some(p)) => {
                let same = match (t.find('{'), t.rfind('}')) {
                    (Some(open), Some(close)) if open < close => {
                        let (before, after) = (&t[..open], &t[close + 1..]);
                        p.len() > before.len() + after.len()
                            && p.starts_with(before)
                            && p.ends_with(after)
                    }
                    _ => t == p,
                };
                if !same {
                    return false;
                }
            }
            _ => return false,
        }
    }
}

/// Resolves `%xx` escapes; invalid ones stay as they are.
pub fn percent_decode(s: &str) -> String {
    if !s.contains('%') {
        return s.to_string();
    }
    let bytes = s.as_bytes();
    let (mut out, mut i) = (Vec::with_capacity(bytes.len()), 0);
    while i < bytes.len() {
        let hex = bytes.get(i + 1..i + 3).filter(|_| bytes[i] == b'%');
        let byte = hex
            .and_then(|h| std::str::from_utf8(h).ok())
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        out.push(byte.unwrap_or(bytes[i]));
        i += if byte.is_some() { 3 } else { 1 };
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn op(method: Method, path: &str) -> Operation {
        Operation {
            method,
            path: path.into(),
            id: None,
            params: Span::default(),
            request: Span::default(),
            request_required: false,
            responses: Span::default(),
            secured: false,
        }
    }

    #[test]
    fn finds_operations() {
        let mut m = ApiModel {
            operations: vec![
                op(Method::GET, "/users/{id}"),
                op(Method::GET, "/users/me"),
                op(Method::GET, "/{a}/{b}"),
                op(Method::GET, "/files/{name}.json"),
            ],
            ..Default::default()
        };
        m.reindex();
        assert_eq!(m.find(&Method::GET, "/users/me"), Some(1));
        assert_eq!(m.find(&Method::GET, "/users/7"), Some(0));
        assert_eq!(m.find(&Method::GET, "/files/x.json"), Some(3));
        assert_eq!(m.find(&Method::GET, "/files/x.xml"), Some(2));
        assert_eq!(m.find(&Method::POST, "/users/7"), None);
        assert_eq!(m.find(&Method::GET, "/users"), None);
    }

    #[test]
    fn bundles_recursive_schemas() {
        let root = serde_json::json!({ "components": { "schemas": {
            "Node": { "properties": { "next": { "$ref": "#/components/schemas/Node" } } }
        }}});
        let m = ApiModel {
            schemas: vec![serde_json::json!({ "$ref": "#/components/schemas/Node" })],
            root: Arc::new(root),
            ..Default::default()
        };
        let b = m.bundle(SchemaId(0));
        assert_eq!(b["allOf"][0]["$ref"], "#/$defs/s0");
        assert_eq!(b["$defs"]["s0"]["properties"]["next"]["$ref"], "#/$defs/s0");
    }
}
