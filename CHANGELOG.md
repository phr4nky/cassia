# Changelog

All crates share one version. Versions follow [Semantic Versioning](https://semver.org).

## 0.1.0 - 2026-12-30

First version.

- `cassia lint` checks OpenAPI 3.0 and 3.1 descriptions, `cassia test` running APIs and `cassia analyze` recorded traffic.
- Rules for RFC 9110, HSTS, cookies and responses that differ from their description.
- `cassia-test` runs the rules in `cargo test` for axum, Phurax and tower services.
- `cassia capture` records traffic with a local reverse proxy.
- Plugins in native libraries, each in a sandbox.
