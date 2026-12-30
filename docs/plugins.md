# Plugins

A plugin is a native library with rules for the `cassia` command. The [example](../examples/plugin) is a complete one.

```toml
[lib]
crate-type = ["cdylib"]

[dependencies]
cassia-core = "0.1"
cassia-plugin = { version = "0.1", default-features = false }
```

```rust
fn rules() -> cassia_core::rule::RuleSet {
    [caching()].into_iter().collect()
}
cassia_plugin::export!(rules);
```

Build it once per platform with `cargo build --release` and list it with its hash (`shasum -a 256 FILE`, or `Get-FileHash FILE` on Windows):

```toml
[[plugins]]
path = "plugins/libacme.so"
sha256 = "…"
```

A changed file is refused. Rules with `.compare` do not work in plugins. Other languages can use the C interface in [`cassia_plugin.h`](../crates/cassia-plugin/include/cassia_plugin.h).

## Sandbox

Each plugin runs in a process of its own. That process gives up its rights before it loads the library, since library code can run while it is loaded.

| | macOS | Linux | Windows |
|---|---|---|---|
| Files, network, programs | Seatbelt | Landlock and seccomp | AppContainer without capabilities and without the rights all apps share |
| Memory | watched from outside | address space limit | job object |
| Time | watched from outside | watched from outside | watched from outside |

- The plugin can read itself and the libraries of the system. It cannot read other files, write files, use the network or start programs.
- It starts without environment variables and without open files except its channel to Cassia.
- It gets exchanges with known credentials masked and can only send findings back. Cassia checks everything that comes back.
- After a crash, or if it exceeds a limit, the plugin is stopped. The other rules continue, the report names the problem, and the exit code is 2.
- If the sandbox cannot be set up, the plugin does not run. There is no switch to change that. Linux needs version 5.13 or later with Landlock enabled.

## Limits of the sandbox

- A bug in the operating system could let a plugin out.
- Apple marks the interface to Seatbelt as deprecated. It still works.
- On Linux a plugin can find out whether a file exists, but not read it.
- On Windows a container has a small private folder, which Cassia removes after the run. It can read the parts of the system that Windows opens to every container.
- A plugin sees the traffic you check, apart from masked credentials. It decides what its findings say, so a bad plugin can put wrong statements into a report.
