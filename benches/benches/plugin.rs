//! What it costs to run rules in a sandboxed plugin instead of in-process.

use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use cassia_core::config::Config;
use cassia_core::rule::RuleSet;
use cassia_core::{Mode, Runner};
use cassia_plugin::{Limits, Plugin, sha256};
use criterion::{Criterion, Throughput};

fn main() {
    // The worker is started from this file.
    cassia_plugin::run_if_worker();
    let mut har = Vec::new();
    cassia_benches::recording(&mut har, 10_000_000).unwrap();
    let mut batch = Vec::new();
    cassia_har::read(har.as_slice(), |mut more| batch.append(&mut more)).unwrap();

    let manifest = concat!(env!("CARGO_MANIFEST_DIR"), "/../Cargo.toml");
    let args = [
        "build",
        "--quiet",
        "--release",
        "--package",
        "example-plugin",
        "--manifest-path",
        manifest,
    ];
    assert!(
        Command::new(env!("CARGO"))
            .args(args)
            .status()
            .unwrap()
            .success()
    );
    let program = std::env::current_exe().unwrap();
    // Benchmarks are in <target>/release/…; the library is next to it.
    let name = format!(
        "{}example_plugin{}",
        std::env::consts::DLL_PREFIX,
        std::env::consts::DLL_SUFFIX
    );
    let library = program
        .ancestors()
        .map(|p| p.join(&name))
        .find(|p| p.exists())
        .expect("the plugin was built");
    let hash = sha256(&fs::read(&library).unwrap());
    let plugin = Plugin::start(Path::new(&library), &hash, Limits::default(), &program).unwrap();

    let mut plugins = RuleSet::new();
    plugins.batch.push(Arc::new(plugin));
    let mut c = Criterion::default().sample_size(20).configure_from_args();
    let mut group = c.benchmark_group("three rules");
    group.throughput(Throughput::Elements(batch.len() as u64));
    for (name, set) in [
        ("in process", example_plugin::rules()),
        ("as plugin", plugins),
    ] {
        let runner = Runner::new(&set, Mode::Analyze, &Config::default());
        group.bench_function(name, |b| b.iter(|| runner.check_all(&batch)));
    }
    group.finish();
    c.final_summary();
}
