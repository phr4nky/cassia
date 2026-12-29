//! Makes values that fit a schema.

use cassia_core::model::{ApiModel, SchemaId, percent_decode};
use serde_json::{Map, Value, json};

/// A value for a schema, or `null` if none can be made up.
pub fn sample(model: &ApiModel, id: SchemaId) -> Value {
    make(model, &model.schemas[id.0 as usize], 0)
}

fn make(model: &ApiModel, schema: &Value, depth: usize) -> Value {
    if depth > 12 {
        return Value::Null;
    }
    if let Some(r) = schema["$ref"].as_str() {
        let target = r
            .strip_prefix('#')
            .and_then(|p| model.root.pointer(&percent_decode(p)));
        return target.map_or(Value::Null, |t| make(model, t, depth + 1));
    }
    for key in ["const", "example", "default"] {
        if let Some(value) = schema.get(key) {
            return value.clone();
        }
    }
    for key in ["examples", "enum"] {
        if let Some(value) = schema[key].as_array().and_then(|a| a.first()) {
            return value.clone();
        }
    }
    for key in ["oneOf", "anyOf"] {
        if let Some(first) = schema[key].as_array().and_then(|a| a.first()) {
            return make(model, first, depth + 1);
        }
    }
    if let Some(all) = schema["allOf"].as_array() {
        let mut out = object(model, schema, depth);
        for part in all {
            match make(model, part, depth + 1) {
                Value::Object(map) => out.extend(map),
                other if all.len() == 1 => return other,
                _ => {}
            }
        }
        return Value::Object(out);
    }
    let kind = match &schema["type"] {
        Value::String(t) => t.as_str(),
        Value::Array(all) => all
            .iter()
            .filter_map(Value::as_str)
            .find(|t| *t != "null")
            .unwrap_or("null"),
        _ if schema.get("properties").is_some() => "object",
        _ if schema.get("items").is_some() => "array",
        _ => "string",
    };
    match kind {
        "object" => Value::Object(object(model, schema, depth)),
        "array" => {
            let count = schema["minItems"].as_u64().unwrap_or(1).min(20);
            let item = make(model, &schema["items"], depth + 1);
            Value::Array(vec![item; count as usize])
        }
        "integer" => number(schema, true),
        "number" => number(schema, false),
        "boolean" => Value::Bool(true),
        "null" => Value::Null,
        _ => text(schema),
    }
}

fn object(model: &ApiModel, schema: &Value, depth: usize) -> Map<String, Value> {
    let required = schema["required"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str);
    let make = |name: &str| {
        let property = &schema["properties"][name];
        // The server sets these itself.
        (property["readOnly"] != true).then(|| (name.to_string(), make(model, property, depth + 1)))
    };
    required.filter_map(make).collect()
}

fn number(schema: &Value, whole: bool) -> Value {
    let limit = |key: &str| schema[key].as_f64();
    let step = schema["multipleOf"].as_f64().filter(|s| *s > 0.0);
    let mut n = match (limit("minimum"), limit("exclusiveMinimum")) {
        (Some(min), _) => min,
        (None, Some(min)) => min + if whole { 1.0 } else { 0.5 },
        (None, None) => 1.0,
    };
    if let Some(max) = limit("maximum") {
        n = n.min(max);
    }
    if let Some(max) = limit("exclusiveMaximum")
        && n >= max
    {
        n = max - if whole { 1.0 } else { 0.5 };
    }
    if let Some(step) = step {
        n = (n / step).ceil() * step;
    }
    if whole || n.fract() == 0.0 {
        json!(n.ceil() as i64)
    } else {
        json!(n)
    }
}

fn text(schema: &Value) -> Value {
    let fixed = match schema["format"].as_str() {
        Some("date-time") => "2026-01-01T00:00:00Z",
        Some("date") => "2026-01-01",
        Some("time") => "00:00:00Z",
        Some("email") => "cassia@example.com",
        Some("uuid") => "00000000-0000-4000-8000-000000000000",
        Some("uri" | "url") => "https://example.com/",
        Some("hostname") => "example.com",
        Some("ipv4") => "192.0.2.1",
        Some("ipv6") => "2001:db8::1",
        Some("byte") => "Y2Fzc2lh",
        _ => "cassia",
    };
    let min = schema["minLength"].as_u64().unwrap_or(0).min(10_000) as usize;
    let max = schema["maxLength"].as_u64().unwrap_or(u64::MAX) as usize;
    let mut out = fixed.to_string();
    while out.len() < min {
        out.push('a');
    }
    out.truncate(max);
    Value::String(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(schema: Value) -> Value {
        let mut model = ApiModel::default();
        model.schemas.push(schema);
        sample(&model, SchemaId(0))
    }

    #[test]
    fn fits_the_schema() {
        assert_eq!(of(json!({"type": "integer", "exclusiveMinimum": 4})), 5);
        assert_eq!(
            of(json!({"type": "number", "minimum": 3, "multipleOf": 5})),
            5
        );
        assert_eq!(of(json!({"type": "integer", "maximum": -2})), -2);
        assert_eq!(
            of(json!({"type": ["null", "string"], "maxLength": 2})),
            "ca"
        );
        assert_eq!(of(json!({"enum": ["x", "y"]})), "x");
        let object = json!({
            "allOf": [{"required": ["a"], "properties": {"a": {"type": "boolean"}}}],
            "required": ["b", "c"],
            "properties": {"b": {"items": {}}, "c": {"readOnly": true}}
        });
        assert_eq!(of(object), json!({"a": true, "b": ["cassia"]}));
    }

    #[test]
    fn recursion_ends() {
        let node =
            json!({"type": "object", "required": ["n"], "properties": {"n": {"$ref": "#/node"}}});
        let mut model = ApiModel::default();
        model.root = std::sync::Arc::new(json!({"node": node}));
        model.schemas.push(node);
        assert!(sample(&model, SchemaId(0)).is_object());
    }
}
