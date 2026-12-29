//! Large descriptions and recordings. They are the same on every run.

use std::io::{self, Write};

use serde_json::{Value, json};

/// An OpenAPI description with this many operations.
pub fn description(operations: usize) -> Value {
    let mut paths = serde_json::Map::new();
    let mut schemas = serde_json::Map::new();
    let problem = json!({ "description": "problem", "content": { "application/problem+json": {
        "schema": { "$ref": "#/components/schemas/Problem" } } } });
    schemas.insert(
        "Problem".into(),
        json!({ "type": "object", "properties": { "title": { "type": "string" } } }),
    );
    for i in 0..operations.div_ceil(4) {
        let name = format!("Thing{i}");
        let schema = json!({ "$ref": format!("#/components/schemas/{name}") });
        let content = json!({ "application/json": { "schema": schema, "example": thing(i) } });
        let id = json!({ "name": "id", "in": "path", "required": true, "schema": { "type": "integer" }, "example": 7 });
        let page =
            json!({ "name": "page", "in": "query", "schema": { "type": "integer", "minimum": 1 } });
        let all = [
            (
                format!("/things{i}"),
                "get",
                json!({ "parameters": [page], "responses": {
                "200": { "description": "ok", "content": content.clone(),
                    "headers": { "ETag": { "schema": { "type": "string" }, "example": "\"v1\"" },
                        "Cache-Control": { "schema": { "type": "string" }, "example": "max-age=60, private" } } },
                "400": problem.clone() } }),
            ),
            (
                format!("/things{i}"),
                "post",
                json!({ "requestBody": { "required": true, "content": content.clone() },
                "responses": { "201": { "description": "made", "content": content.clone(),
                    "headers": { "Location": { "schema": { "type": "string" }, "example": "/things/7" } } },
                "422": problem.clone() } }),
            ),
            (
                format!("/things{i}/{{id}}"),
                "get",
                json!({ "parameters": [id.clone()], "responses": {
                "200": { "description": "ok", "content": content }, "404": problem.clone() } }),
            ),
            (
                format!("/things{i}/{{id}}"),
                "delete",
                json!({ "parameters": [id], "responses": {
                "204": { "description": "gone" }, "404": problem.clone() } }),
            ),
        ];
        for (path, method, operation) in all.into_iter().take(operations - i * 4) {
            paths.entry(path).or_insert_with(|| json!({}))[method] = operation;
        }
        schemas.insert(name, json!({ "type": "object", "required": ["id", "name", "tags"], "properties": {
            "id": { "type": "integer" }, "name": { "type": "string", "maxLength": 100 },
            "tags": { "type": "array", "items": { "type": "string" } },
            "price": { "type": "object", "properties": { "amount": { "type": "number" }, "currency": { "enum": ["EUR", "USD"] } } } } }));
    }
    json!({ "openapi": "3.1.0", "info": { "title": "Large", "version": "1" }, "paths": paths,
        "components": { "schemas": schemas } })
}

fn thing(i: usize) -> Value {
    json!({ "id": i, "name": format!("Thing {i}"), "tags": ["a", "b"], "price": { "amount": 1.5, "currency": "EUR" } })
}

/// Writes a recording of at least this many bytes. One in a hundred
/// responses has a mistake.
pub fn recording(out: &mut impl Write, bytes: u64) -> io::Result<u64> {
    let list: Vec<Value> = (0..40).map(thing).collect();
    let list = serde_json::to_string(&list)?;
    out.write_all(b"{\"log\":{\"version\":\"1.2\",\"creator\":{\"name\":\"generated\",\"version\":\"1\"},\"entries\":[\n")?;
    let (mut written, mut n) = (0, 0u64);
    while written < bytes {
        let header = |name: &str, value: &str| json!({ "name": name, "value": value });
        let tag = if n % 100 == 7 { "v1" } else { "\"v1\"" };
        let entry = json!({
            "startedDateTime": "2026-01-01T10:00:00.000Z", "time": 12.5,
            "request": { "method": "GET", "url": format!("https://api.example.com/things{}/{n}?page=2", n % 250),
                "httpVersion": "HTTP/1.1", "cookies": [], "queryString": [{ "name": "page", "value": "2" }],
                "headers": [header("Host", "api.example.com"), header("Accept", "application/json, */*;q=0.5"),
                    header("Accept-Encoding", "gzip, br"), header("User-Agent", "bench/1.0")],
                "headersSize": -1, "bodySize": 0 },
            "response": { "status": 200, "statusText": "OK", "httpVersion": "HTTP/1.1", "cookies": [],
                "headers": [header("Content-Type", "application/json"), header("ETag", tag),
                    header("Date", "Thu, 01 Jan 2026 10:00:00 GMT"), header("Cache-Control", "max-age=60"),
                    header("Vary", "Accept-Encoding"), header("Server", "bench")],
                "content": { "size": list.len(), "mimeType": "application/json", "text": list },
                "redirectURL": "", "headersSize": -1, "bodySize": -1 },
            "cache": {}, "timings": { "send": 0, "wait": 12, "receive": 0 }
        });
        let text = serde_json::to_string(&entry)?;
        if n > 0 {
            out.write_all(b",\n")?;
        }
        out.write_all(text.as_bytes())?;
        written += text.len() as u64 + 2;
        n += 1;
    }
    out.write_all(b"\n]}}\n")?;
    Ok(n)
}
