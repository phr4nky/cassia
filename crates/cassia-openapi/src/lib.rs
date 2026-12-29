//! Loads OpenAPI 3.0 and 3.1 descriptions, as JSON or YAML, into Cassia's
//! compact model.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use cassia_core::model::{
    ApiModel, HeaderSpec, MediaSpec, Operation, ParamPlace, Parameter, ResponseSpec, SchemaId,
    Span, StatusKey, percent_decode,
};
use http::{HeaderName, Method};
use serde_json::{Map, Value, json};

/// Where other files of a description are kept in its document.
const FILES: &str = "x-cassia-files";
const METHODS: [&str; 8] = [
    "get", "put", "post", "delete", "options", "head", "patch", "trace",
];

/// A loaded description.
#[derive(Debug)]
pub struct Loaded {
    /// The model.
    pub model: ApiModel,
    /// Parts that were skipped, and why.
    pub notes: Vec<String>,
}

/// Loads a file and the files it refers to.
pub fn load(path: &Path) -> Result<Loaded, String> {
    let mut files = Files::default();
    let mut root = files.read(path)?;
    files.inline(&mut root, path)?;
    if !files.docs.is_empty() {
        let docs = files
            .docs
            .into_iter()
            .map(Option::unwrap_or_default)
            .collect();
        if let Value::Object(map) = &mut root {
            map.insert(FILES.into(), Value::Array(docs));
        }
    }
    from_value(root)
}

/// Loads a description from text. References to other files do not work.
pub fn parse(text: &str) -> Result<Loaded, String> {
    from_value(parse_document(text)?)
}

fn parse_document(text: &str) -> Result<Value, String> {
    let text = text.trim_start_matches('\u{feff}');
    if text.trim_start().starts_with('{') {
        serde_json::from_str(text).map_err(|e| e.to_string())
    } else {
        serde_saphyr::from_str(text).map_err(|e| e.to_string())
    }
}

#[derive(Default)]
struct Files {
    known: HashMap<PathBuf, usize>,
    docs: Vec<Option<Value>>,
}

impl Files {
    fn read(&self, path: &Path) -> Result<Value, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        parse_document(&text).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// Reads the files that `$ref`s name and points the references to where
    /// their content will be in the one document.
    fn inline(&mut self, value: &mut Value, base: &Path) -> Result<(), String> {
        match value {
            Value::Object(map) => {
                if let Some(Value::String(r)) = map.get_mut("$ref")
                    && !r.starts_with('#')
                {
                    if r.contains("://") {
                        return Err(format!("`{r}`: references to the network are not loaded"));
                    }
                    let (file, pointer) = r.split_once('#').unwrap_or((r, ""));
                    let path = base.with_file_name("").join(percent_decode(file));
                    let index = self.add(&path)?;
                    *r = format!("#/{FILES}/{index}{pointer}");
                }
                map.values_mut().try_for_each(|v| self.inline(v, base))
            }
            Value::Array(all) => all.iter_mut().try_for_each(|v| self.inline(v, base)),
            _ => Ok(()),
        }
    }

    fn add(&mut self, path: &Path) -> Result<usize, String> {
        let real = path
            .canonicalize()
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if let Some(index) = self.known.get(&real) {
            return Ok(*index);
        }
        let index = self.docs.len();
        self.known.insert(real.clone(), index);
        self.docs.push(None);
        let mut doc = self.read(&real)?;
        // References within that file now start at its new place.
        relocate(&mut doc, index);
        self.inline(&mut doc, &real)?;
        self.docs[index] = Some(doc);
        Ok(index)
    }
}

fn relocate(value: &mut Value, index: usize) {
    match value {
        Value::Object(map) => {
            if let Some(Value::String(r)) = map.get_mut("$ref")
                && let Some(pointer) = r.strip_prefix('#')
            {
                *r = format!("#/{FILES}/{index}{pointer}");
            }
            map.values_mut().for_each(|v| relocate(v, index));
        }
        Value::Array(all) => all.iter_mut().for_each(|v| relocate(v, index)),
        _ => {}
    }
}

/// Makes a model from a parsed document.
pub fn from_value(mut root: Value) -> Result<Loaded, String> {
    let version = match (&root["openapi"], &root["swagger"]) {
        (Value::String(v), _) => v.clone(),
        (_, Value::Null) => return Err("this is not an OpenAPI description".into()),
        _ => return Err("OpenAPI 2.0 is not supported; convert the description to 3.0".into()),
    };
    if !version.starts_with("3.") {
        return Err(format!("OpenAPI {version} is not supported"));
    }
    if version.starts_with("3.0") {
        modernize(&mut root);
    }
    let mut loader = Loader {
        root: &root,
        model: ApiModel::default(),
        notes: Vec::new(),
    };
    loader.run()?;
    let (mut model, notes) = (loader.model, loader.notes);
    model.root = Arc::new(root);
    model.reindex();
    Ok(Loaded { model, notes })
}

/// Turns the schema dialect of 3.0 into JSON Schema 2020-12.
fn modernize(value: &mut Value) {
    match value {
        Value::Object(map) => {
            if matches!(map.get("$ref"), Some(Value::String(_))) {
                // Siblings of a reference have no meaning in 3.0.
                map.retain(|k, _| k == "$ref");
                return;
            }
            if map.get("nullable") == Some(&Value::Bool(true)) {
                if let Some(Value::String(t)) = map.get("type") {
                    let types = json!([t, "null"]);
                    map.insert("type".into(), types);
                }
                if let Some(Value::Array(all)) = map.get_mut("enum")
                    && !all.contains(&Value::Null)
                {
                    all.push(Value::Null);
                }
            }
            for (exclusive, limit) in [
                ("exclusiveMinimum", "minimum"),
                ("exclusiveMaximum", "maximum"),
            ] {
                if let Some(Value::Bool(on)) = map.get(exclusive) {
                    let on = *on;
                    map.remove(exclusive);
                    if on && let Some(n) = map.remove(limit) {
                        map.insert(exclusive.into(), n);
                    }
                }
            }
            for (key, value) in map.iter_mut() {
                if !matches!(key.as_str(), "example" | "examples" | "default" | "enum") {
                    modernize(value);
                }
            }
        }
        Value::Array(all) => all.iter_mut().for_each(modernize),
        _ => {}
    }
}

struct Loader<'a> {
    root: &'a Value,
    model: ApiModel,
    notes: Vec<String>,
}

impl<'a> Loader<'a> {
    fn run(&mut self) -> Result<(), String> {
        let root = self.root;
        self.model.title = root["info"]["title"].as_str().unwrap_or("API").to_string();
        let (server, base) = server(root);
        self.model.server = server;
        self.model.base = base.clone();
        let Some(paths) = root["paths"].as_object() else {
            self.notes.push("The description has no paths.".into());
            return Ok(());
        };
        for (path, item) in paths {
            if !path.starts_with('/') {
                continue;
            }
            let Some(item) = self.resolve(item).and_then(Value::as_object) else {
                self.notes.push(format!("{path} could not be read."));
                continue;
            };
            for name in METHODS {
                if let Some(op) = item.get(name).and_then(Value::as_object) {
                    let full = format!("{base}{path}");
                    self.operation(name, full.into(), item, op);
                }
            }
        }
        Ok(())
    }

    fn operation(
        &mut self,
        method: &str,
        path: Arc<str>,
        item: &'a Map<String, Value>,
        op: &'a Map<String, Value>,
    ) {
        let method: Method = method.to_ascii_uppercase().parse().expect("from the list");
        let place = format!("{method} {path}");
        let params = self.parameters(&place, item.get("parameters"), op.get("parameters"));
        let body = op.get("requestBody").and_then(|b| self.resolve(b));
        let request = body.map_or(Span::default(), |b| self.content(b.get("content")));
        let request_required = body.is_some_and(|b| b["required"] == true);

        let mut responses = Vec::new();
        for (status, response) in op
            .get("responses")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
        {
            if status.starts_with("x-") {
                continue;
            }
            let Some(key) = status_key(status) else {
                self.notes
                    .push(format!("{place}: `{status}` is not a status code."));
                continue;
            };
            let Some(response) = self.resolve(response) else {
                self.notes
                    .push(format!("{place}: the response {status} could not be read."));
                continue;
            };
            let headers = self.headers(&place, response.get("headers"));
            let media = self.content(response.get("content"));
            responses.push(ResponseSpec {
                status: key,
                headers,
                media,
            });
        }
        let responses = span(&mut self.model.responses, responses);
        let security = op.get("security").or_else(|| self.root.get("security"));
        let secured = security.and_then(Value::as_array).is_some_and(|all| {
            !all.is_empty()
                && all
                    .iter()
                    .all(|s| s.as_object().is_some_and(|s| !s.is_empty()))
        });
        self.model.operations.push(Operation {
            method,
            path,
            id: op
                .get("operationId")
                .and_then(Value::as_str)
                .map(String::from),
            params,
            request,
            request_required,
            responses,
            secured,
        });
    }

    fn parameters(
        &mut self,
        place: &str,
        shared: Option<&'a Value>,
        own: Option<&'a Value>,
    ) -> Span {
        let mut all: Vec<Parameter> = Vec::new();
        let given = [shared, own]
            .into_iter()
            .flatten()
            .filter_map(Value::as_array)
            .flatten();
        for value in given {
            let Some(value) = self.resolve(value) else {
                self.notes
                    .push(format!("{place}: a parameter could not be read."));
                continue;
            };
            let name = value["name"].as_str().unwrap_or_default().to_string();
            let kind = match value["in"].as_str() {
                Some("path") => ParamPlace::Path,
                Some("query") => ParamPlace::Query,
                Some("header") => ParamPlace::Header,
                Some("cookie") => ParamPlace::Cookie,
                _ => continue,
            };
            // The specification says to ignore these.
            let ignored = ["accept", "authorization", "content-type"];
            if kind == ParamPlace::Header && ignored.contains(&name.to_ascii_lowercase().as_str()) {
                continue;
            }
            let schema = self.schema_of(value);
            let example = self.example(value);
            all.retain(|p| p.name != name || p.place != kind);
            all.push(Parameter {
                name,
                place: kind,
                required: value["required"] == true || kind == ParamPlace::Path,
                schema,
                example,
            });
        }
        span(&mut self.model.params, all)
    }

    fn headers(&mut self, place: &str, headers: Option<&'a Value>) -> Span {
        let mut all = Vec::new();
        for (name, value) in headers.and_then(Value::as_object).into_iter().flatten() {
            if name.eq_ignore_ascii_case("content-type") {
                continue;
            }
            let (Ok(name), Some(value)) =
                (HeaderName::try_from(name.as_str()), self.resolve(value))
            else {
                self.notes
                    .push(format!("{place}: the header `{name}` could not be read."));
                continue;
            };
            let example = self.example(value).as_ref().and_then(simple_style);
            all.push(HeaderSpec {
                name,
                required: value["required"] == true,
                schema: self.schema_of(value),
                example,
            });
        }
        span(&mut self.model.headers, all)
    }

    fn content(&mut self, content: Option<&'a Value>) -> Span {
        let mut all = Vec::new();
        for (media_type, value) in content.and_then(Value::as_object).into_iter().flatten() {
            let schema = value.get("schema").map(|s| self.schema(s));
            let example = self.example(value);
            all.push(MediaSpec {
                media_type: media_type.clone(),
                schema,
                example,
            });
        }
        span(&mut self.model.media, all)
    }

    fn schema_of(&mut self, value: &'a Value) -> Option<SchemaId> {
        let first = || {
            value
                .get("content")?
                .as_object()?
                .values()
                .next()?
                .get("schema")
        };
        let schema = value.get("schema").or_else(first)?;
        Some(self.schema(schema))
    }

    fn schema(&mut self, schema: &Value) -> SchemaId {
        self.model.schemas.push(schema.clone());
        SchemaId(self.model.schemas.len() as u32 - 1)
    }

    /// An example given for a parameter, header or content, or a value that
    /// its schema fixes.
    fn example(&self, value: &'a Value) -> Option<Value> {
        if let Some(example) = value.get("example") {
            return Some(example.clone());
        }
        let named = value.get("examples").and_then(Value::as_object);
        let named = named
            .into_iter()
            .flat_map(Map::values)
            .find_map(|e| self.resolve(e)?.get("value"));
        if let Some(example) = named {
            return Some(example.clone());
        }
        let schema = self.resolve(value.get("schema")?)?;
        let fixed = schema.get("const").or_else(|| schema.get("example"));
        let listed = || schema.get("examples")?.as_array()?.first();
        fixed.or_else(listed).cloned()
    }

    fn resolve(&self, value: &'a Value) -> Option<&'a Value> {
        let mut value = value;
        for _ in 0..32 {
            match value.get("$ref").and_then(Value::as_str) {
                None => return Some(value),
                Some(r) => value = self.root.pointer(&percent_decode(r.strip_prefix('#')?))?,
            }
        }
        None
    }
}

fn span<T>(all: &mut Vec<T>, new: Vec<T>) -> Span {
    let start = all.len() as u32;
    all.extend(new);
    Span {
        start,
        end: all.len() as u32,
    }
}

fn status_key(status: &str) -> Option<StatusKey> {
    if status == "default" {
        return Some(StatusKey::Default);
    }
    if status.len() == 3 && status[1..].eq_ignore_ascii_case("xx") {
        return status[..1]
            .parse()
            .ok()
            .filter(|c| (1..=5).contains(c))
            .map(StatusKey::Class);
    }
    let code = status.parse().ok().filter(|c| (100..600).contains(c));
    code.map(StatusKey::Code)
}

/// The first server's URL, if absolute, and its path.
fn server(root: &Value) -> (Option<String>, String) {
    let server = &root["servers"][0];
    let mut url = server["url"].as_str().unwrap_or("/").to_string();
    for (name, variable) in server["variables"].as_object().into_iter().flatten() {
        url = url.replace(
            &format!("{{{name}}}"),
            variable["default"].as_str().unwrap_or_default(),
        );
    }
    let url = url.trim_end_matches('/').to_string();
    match url.split_once("://") {
        Some((_, rest)) => {
            let path = rest.find('/').map_or("", |i| &rest[i..]).to_string();
            (Some(url), path)
        }
        None if url.is_empty() || url.starts_with('/') => (None, url),
        None => (None, format!("/{url}")),
    }
}

/// A value as it stands in a header field.
fn simple_style(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s.clone()),
        Value::Number(_) | Value::Bool(_) => Some(value.to_string()),
        Value::Array(all) => {
            let all: Option<Vec<_>> = all.iter().map(simple_style).collect();
            all.map(|a| a.join(", "))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const YAML: &str = r##"
openapi: 3.0.3
info: { title: Shop, version: "1" }
servers:
  - url: https://{host}/v1/
    variables: { host: { default: shop.test } }
security: [{ key: [] }]
paths:
  /items/{id}:
    parameters:
      - { name: id, in: path, required: true, schema: { type: integer }, example: 7 }
      - { name: lang, in: query, schema: { type: string } }
    get:
      operationId: item
      security: []
      parameters:
        - { name: lang, in: query, required: true, schema: { type: string } }
        - { name: Accept, in: header, schema: { type: string } }
      responses:
        "200":
          description: ok
          headers:
            ETag: { $ref: "#/components/headers/Tag" }
          content:
            application/json:
              schema: { $ref: "#/components/schemas/Item" }
        4XX: { description: bad }
        default: { description: other }
components:
  headers:
    Tag: { required: true, schema: { type: string }, example: '"a"' }
  schemas:
    Item:
      type: object
      properties:
        note: { type: string, nullable: true }
        price: { type: number, minimum: 0, exclusiveMinimum: true }
"##;

    #[test]
    fn loads_yaml() {
        let m = parse(YAML).unwrap().model;
        assert_eq!(
            (m.title.as_str(), m.server.as_deref()),
            ("Shop", Some("https://shop.test/v1"))
        );
        let op = &m.operations[0];
        assert_eq!((&*op.path, op.secured), ("/v1/items/{id}", false));
        let params = &m.params[op.params.range()];
        assert_eq!(params.len(), 2);
        assert!(params.iter().any(|p| p.name == "lang" && p.required));
        assert_eq!(m.response(op, 404).unwrap().status, StatusKey::Class(4));
        assert_eq!(m.response(op, 500).unwrap().status, StatusKey::Default);
        let ok = m.response(op, 200).unwrap();
        assert_eq!(
            m.headers[ok.headers.range()][0].example.as_deref(),
            Some("\"a\"")
        );
        let schema = m.bundle(m.media[ok.media.range()][0].schema.unwrap());
        let item = &schema["$defs"]["s0"]["properties"];
        assert_eq!(item["note"]["type"], json!(["string", "null"]));
        assert_eq!(item["price"]["exclusiveMinimum"], 0);
        assert_eq!(item["price"]["minimum"], Value::Null);
    }

    #[test]
    fn follows_other_files() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("a.yaml"),
            "openapi: 3.1.0\ninfo: {title: A}\npaths:\n  /a:\n    $ref: 'sub/b.yaml#/item'\n",
        )
        .unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        std::fs::write(
            dir.path().join("sub/b.yaml"),
            "item:\n  get:\n    responses:\n      200:\n        content:\n          application/json:\n            schema: {$ref: '#/s'}\ns: {type: integer, $comment: x, next: {$ref: '../a.yaml'}}\n",
        )
        .unwrap();
        let m = load(&dir.path().join("a.yaml")).unwrap().model;
        assert_eq!(m.operations.len(), 1);
        assert_eq!(m.bundle(SchemaId(0))["$defs"]["s0"]["type"], "integer");
    }

    #[test]
    fn explains_what_it_cannot_load() {
        assert!(parse("{\"swagger\": \"2.0\"}").unwrap_err().contains("2.0"));
        assert!(parse("a: 1").is_err());
        assert!(parse("[").is_err());
    }
}
