# Settings

`cassia.toml` is read from the current folder. Paths in it start at its own folder. An unknown entry or rule name is an error, so a typing mistake cannot switch a check off.

This is the file of the [shop example](../examples/shop):

```toml
# Settings for the `cassia` command. Every entry is optional.

spec = "openapi.yaml"
target = "http://127.0.0.1:3000"

# Lowest severity that makes a run fail: error, warning or never.
fail-on = "error"

# Rule sets to use; all if missing.
sets = ["rfc9110", "openapi", "cookies", "hsts"]

[rules]
# off, info, warning or error; "hsts/*" stands for a whole set.
# The router answers unknown methods with 405.
"rfc9110/unknown-method" = "off"

[test]
allow-writes = true
concurrency = 8
timeout = 10

[test.headers]
# ${NAME} is replaced by an environment variable, so secrets stay out of here.
Accept-Language = "en"

# [[plugins]]
# path = "../../target/release/libexample_plugin.so"
# sha256 = "…"
# timeout = 10   # seconds per batch
# memory = 256   # MiB
```

The entry of a rule wins over the entry of its set, and that over `"*"`. Without an entry, requirements with MUST are errors and those with SHOULD are warnings. `sets` does not affect plugins: whatever is listed runs.

Options on the command line win over the file.
