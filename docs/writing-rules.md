# Writing rules

A rule says when it applies and what violates it. The same rule works in all modes.

```rust
use cassia_core::rule::{RuleDef, should};
use http::header::CACHE_CONTROL;

fn caching() -> RuleDef {
    should("acme/caching", "Successful answers to GET should say how to cache them.")
        .source("ACME guideline 12", "https://acme.example/guidelines#12")
        .methods(&["GET"])
        .class(2)
        .check(|x| match x.response.headers.has(&CACHE_CONTROL) {
            true => Ok(()),
            false => Err("Cache-Control is missing".into()),
        })
        .good("GET / => 200 | Cache-Control: no-store")
        .bad("GET / => 200")
}
```

- `must` makes errors, `should` makes warnings.
- The name has the form `set/rule`.
- `.methods`, `.status`, `.class`, `.on_request` and `.on_response` limit the rule. Cassia uses them to skip rules quickly, so prefer them to `.when`, which takes any function.
- `.check` returns a message for a violation. Say what is wrong, and leave out values that may be secret.
- `.client()` marks a duty of the client. Such rules do not run in tests, where Cassia is the client.
- `.wire()` marks a rule about something that only a connection shows.
- `.modes(…)` limits the modes. `.compare` looks at several exchanges at once.

In lint, headers and content may be unknown: a described header without an example has no value, and content without an example has no bytes. Only report what is certain.

## Examples

`.good` and `.bad` describe exchanges in one line:

```text
POST /items | Content-Type: text/plain || hello => 201 | Location: /items/7 || made
```

Method and target come first, then fields after `|` and content after `||`. The response follows after `=>`. ` && ` separates several exchanges, `^Name: value` is a trailer, and `HTTP/1.0` and `@1700000000` (the time) can follow the target or status. `cassia_core::example::parse` reads them, so a test can run each example against its rule.

## Using rules

- In `cargo test`: `Cassia::new("openapi.yaml").rule(caching())`.
- With the `cassia` command: build them as a [plugin](plugins.md).
- In a program of your own: put them in a `RuleSet` and use `Runner` from `cassia-core` with `cassia-engine`.
