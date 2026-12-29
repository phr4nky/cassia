# Benchmarks

Measured on 29 December 2026 on an Apple silicon Mac with 18 cores and 48 GB of memory, with Rust 1.100 and macOS 27.2. The input is generated and the same on every run.

| Task | Target | Result |
|---|---|---|
| Lint a description with 1,000 operations (1.5 MB), whole command | under 100 ms | 20 ms |
| Analyze a recording of 1 GB (193,989 exchanges), peak memory | under 200 MB | 78 MB |
| The same with a description, peak memory | under 200 MB | 95 MB |

The first start of a newly built program took 0.4 s, because macOS checks it once. The recording took 3.5 s, or 4.1 s with a description.

## Plugins

Three small rules over 10 MB of traffic, already in memory:

| | Time per exchange |
|---|---|
| In process | 0.02 µs |
| As plugin | 4.9 µs |

Nearly all of it is the cost of masking and copying each exchange for the other process, so it hardly depends on the number of rules. For the recording of 1 GB that is about one second.

## Repeat it

```sh
cargo bench -p cassia-benches
cargo build --release -p cassia-cli -p cassia-benches
target/release/cassia-benches spec 1000 > spec.json
target/release/cassia-benches har 1000000000 > traffic.har
/usr/bin/time -l target/release/cassia lint spec.json       # Linux: time -v
/usr/bin/time -l target/release/cassia analyze traffic.har
```
