# Testing Rust applications

`cassia-test` runs the rules inside `cargo test`.

```rust
use cassia_test::Cassia;

#[tokio::test(flavor = "multi_thread")]
async fn conforms() {
    Cassia::new("openapi.yaml")         // relative to the package
        .config("cassia.toml")          // optional: levels and headers
        .header("Authorization", "Bearer test")
        .without("rfc9110/unknown-method")
        .allow_writes()                 // also POST, PUT, PATCH, DELETE
        .axum(my_app::router())
        .run()
        .await
        .assert_clean();
}
```

`assert_clean` fails on errors, `assert_no_warnings` on warnings as well. `run` returns the report and the exchanges if you want to look at them yourself.

## Frameworks

| Application | Call | Feature |
|---|---|---|
| axum 0.8 | `.axum(router)` | `axum`, on by default |
| Phurax 0.1 | `.phurax(router)` | `phurax` |
| any `tower::Service` over `http` types | `.tower(service)` | none |
| anything else | implement `App` and use `.app(…)` | none |

For a tower service the request content must be made from `Bytes`; response content and errors can have any usual type.

## What runs where

The application is called directly. A server adds things that are missing then, such as `Date` and `Content-Length`. Rules about those are marked as wire-level. For them, Cassia serves the application with hyper on a temporary port of this computer and repeats the requests that only read.

These rules therefore judge hyper together with your application. If you serve it in another way, also run `cassia test` against the real server.
