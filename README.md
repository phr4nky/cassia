# Cassia

Cassia checks HTTP APIs against the HTTP RFCs and their OpenAPI description. It is written in Rust and made for Rust projects; the command line tool works with any HTTP API.

One set of rules runs in three modes:

| Mode | Checks | With |
|---|---|---|
| lint | the OpenAPI description | `cassia lint openapi.yaml` |
| test | a running API or a Rust application | `cassia test` or `cargo test` |
| analyze | recorded traffic (HAR) | `cassia analyze traffic.har` |

## In `cargo test`

```toml
[dev-dependencies]
cassia-test = "0.1"
```

```rust
use cassia_test::Cassia;

#[tokio::test(flavor = "multi_thread")]
async fn conforms() {
    Cassia::new("openapi.yaml").axum(my_app::router()).run().await.assert_clean();
}
```

The router is called directly, without a server. [Testing Rust applications](docs/testing.md) covers axum, Phurax and any other tower service.

## On the command line

```sh
cargo install cassia-cli
cassia lint openapi.yaml
cassia test openapi.yaml --target http://localhost:3000
```

A report names the rule, the place and the section to read:

```text
error rfc9110/unauthorized-without-challenge
  A 401 response must have a challenge in WWW-Authenticate. (RFC 9110, section 15.5.2)
    GET /private → 401: WWW-Authenticate is missing
```

`cassia test` sends only GET, HEAD and OPTIONS unless you allow writes. Reports and recordings mask credentials that Cassia recognizes.

## Rules

| Set | Source |
|---|---|
| `rfc9110` | HTTP Semantics, RFC 9110 |
| `cookies` | Cookies, draft 22 of RFC 6265bis |
| `hsts` | HTTP Strict Transport Security, RFC 6797 |
| `openapi` | your own API description |

Every requirement of the three texts is listed next to its rule set. It is either checked by a rule or has a reason why traffic cannot show it. The tests fail if one is missing.

## Documentation

- [Commands](docs/commands.md)
- [Settings](docs/settings.md)
- [Testing Rust applications](docs/testing.md)
- [Writing rules](docs/writing-rules.md)
- [Plugins and their sandbox](docs/plugins.md)
- [Benchmarks](docs/benchmarks.md)

The [shop](examples/shop) is a complete example. Cassia needs Rust 1.95 or later to build.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for branches, checks and releases. Changes are listed in the [changelog](CHANGELOG.md).

## License

MIT, see [LICENSE](LICENSE).
