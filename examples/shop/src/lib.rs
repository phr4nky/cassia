//! A small shop. `cargo test -p shop` tests it with Cassia.

use axum::extract::Path;
use axum::http::header::{ALLOW, CACHE_CONTROL, CONTENT_TYPE, ETAG, IF_NONE_MATCH, LOCATION};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodRouter, get, post};
use axum::{Json, Router};
use serde_json::{Value, json};

fn problem(status: StatusCode, title: &str) -> Response {
    let body = json!({ "title": title, "status": status.as_u16() });
    let media = [(CONTENT_TYPE, "application/problem+json")];
    (status, media, body.to_string()).into_response()
}

async fn item(Path(id): Path<u32>, headers: HeaderMap) -> Response {
    if id != 7 {
        return problem(StatusCode::NOT_FOUND, "There is no such item.");
    }
    let cache = [(ETAG, "\"v1\""), (CACHE_CONTROL, "max-age=60")];
    let known = headers.get(IF_NONE_MATCH).and_then(|v| v.to_str().ok());
    if known.is_some_and(|v| {
        v == "*"
            || v.split(',')
                .any(|t| t.trim().trim_start_matches("W/") == "\"v1\"")
    }) {
        return (StatusCode::NOT_MODIFIED, cache).into_response();
    }
    (cache, Json(json!({ "id": 7, "name": "Cinnamon" }))).into_response()
}

async fn create(Json(_): Json<Value>) -> Response {
    let body = Json(json!({ "id": 7, "name": "Cinnamon" }));
    (StatusCode::CREATED, [(LOCATION, "/items/7")], body).into_response()
}

/// Adds what every path needs: OPTIONS, and 405 with an explanation.
fn path(methods: MethodRouter, allow: &'static str) -> MethodRouter {
    methods
        .options(move || async move { (StatusCode::NO_CONTENT, [(ALLOW, allow)]) })
        .fallback(move || async move {
            let mut response = problem(
                StatusCode::METHOD_NOT_ALLOWED,
                "This method is not allowed here.",
            );
            response
                .headers_mut()
                .insert(ALLOW, allow.parse().expect("a valid value"));
            response
        })
}

/// The application.
pub fn app() -> Router {
    Router::new()
        .route("/items", path(post(create), "POST, OPTIONS"))
        .route("/items/{id}", path(get(item), "GET, HEAD, OPTIONS"))
        .route(
            "/health",
            path(get(|| async { "ok" }), "GET, HEAD, OPTIONS"),
        )
        .fallback(|| async { problem(StatusCode::NOT_FOUND, "There is no such page.") })
}
