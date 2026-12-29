# Commands

All commands read `cassia.toml` in the current folder if it exists, or the file given with `--config`. See [settings](settings.md).

`lint`, `test`, `analyze` and `capture` share these options:

| Option | Meaning |
|---|---|
| `--format text\|json\|sarif` | Format of the report. The text format shows at most 20 places per rule; the others have all. |
| `--output FILE` | Write the report to a file. |
| `--fail-on error\|warning\|never` | Lowest severity that makes the run fail. |

| Exit code | Meaning |
|---|---|
| 0 | Everything is fine. |
| 1 | There are findings. |
| 2 | Something could not be checked, for example because of a missing file, an API that does not answer or a stopped plugin. |

## `cassia lint [SPEC]`

Checks an OpenAPI 3.0 or 3.1 description in YAML or JSON. Cassia judges the described responses with their headers and examples.

## `cassia test [SPEC] --target URL`

Sends requests that follow the description and judges the answers.

- Only GET, HEAD and OPTIONS are sent, plus one request with an unknown method. `--allow-writes` adds POST, PUT, PATCH and DELETE. Use it only with an API whose data may change.
- `--header "Authorization: Bearer …"` adds a field to each request. Arguments can be visible to other users of the computer; `cassia.toml` can take the value from an environment variable instead.
- Values for parameters come from the examples in the description, or else from the schema. Give path parameters an example that exists.

## `cassia analyze RECORDING`

Checks a HAR file, as browsers and proxies write it. `-` reads the standard input. With `--spec`, the traffic is compared with a description as well. The file is read as a stream, so its size does not matter.

## `cassia capture --target URL`

Starts a reverse proxy on `127.0.0.1` that forwards requests to the target and records them until Ctrl-C.

- `--har FILE` writes a recording. An existing file is never overwritten.
- `--analyze` judges the traffic and prints a report at the end. `--spec` compares it with a description.
- `--port` is 8080 by default; 0 takes a free port.

Clients talk to the proxy without TLS. The proxy itself reaches `https` targets and checks their certificates. It does not intercept HTTPS and needs no certificate of its own.

Known credential fields, cookies and secrets in URLs, JSON and forms are masked before anything is written. Secrets in other content, such as HTML, stay, so look at a recording before you share it.

## `cassia rules list`

Lists all rules with their level. `--json` prints all details.

## `cassia explain RULE`

Shows source, level, modes and examples of a rule.
