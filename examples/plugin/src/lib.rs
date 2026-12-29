//! Rules of a company, as a plugin for Cassia.

use cassia_core::rule::{RuleSet, must, should};
use http::HeaderName;
use http::header::{CACHE_CONTROL, CONTENT_TYPE};

/// The rules.
pub fn rules() -> RuleSet {
    let request_id = HeaderName::from_static("x-request-id");
    [
        should(
            "acme/caching",
            "Successful answers to GET should say how to cache them.",
        )
        .methods(&["GET"])
        .class(2)
        .check(|x| match x.response.headers.has(&CACHE_CONTROL) {
            true => Ok(()),
            false => Err("Cache-Control is missing".into()),
        })
        .good("GET / => 200 | Cache-Control: no-store")
        .bad("GET / => 200"),
        must(
            "acme/request-id",
            "Failures of the server must have a request id.",
        )
        .class(5)
        .check(move |x| match x.response.headers.has(&request_id) {
            true => Ok(()),
            false => Err("X-Request-Id is missing".into()),
        })
        .good("GET / => 500 | X-Request-Id: 1")
        .bad("GET / => 500"),
        must(
            "acme/problem",
            "Failures must be described as application/problem+json.",
        )
        .when(|x| (x.class(4) || x.class(5)) && x.response.body.is_present())
        .check(|x| match x.response.headers.get(&CONTENT_TYPE) {
            Some(media) if media.starts_with("application/problem+json") => Ok(()),
            Some(media) => Err(format!("the content is {media}")),
            None => Err("Content-Type is missing".into()),
        })
        .good("GET / => 404 | Content-Type: application/problem+json || {}")
        .bad("GET / => 404 | Content-Type: text/html || oh"),
    ]
    .into_iter()
    .collect()
}

cassia_plugin::export!(rules);
