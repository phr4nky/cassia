//! How long lint and analyze take.

use std::sync::Arc;

use cassia_core::config::Config;
use cassia_core::rule::RuleSet;
use cassia_core::{Mode, Runner};
use criterion::{Criterion, Throughput, criterion_group, criterion_main};

fn rules() -> RuleSet {
    let mut set = cassia_rules_rfc9110::rules();
    set.extend(cassia_rules_hsts::rules());
    set.extend(cassia_rules_cookies::rules());
    set
}

fn lint(c: &mut Criterion) {
    let text = serde_json::to_string(&cassia_benches::description(1000)).unwrap();
    c.bench_function("lint/1000 operations, from text to report", |b| {
        b.iter(|| {
            let model = Arc::new(cassia_openapi::parse(&text).unwrap().model);
            let mut set = rules();
            set.extend(cassia_rules_openapi::rules(model.clone()));
            cassia_engine::lint(
                &model,
                &Runner::new(&set, Mode::Lint, &Config::default()),
                "bench",
            )
        });
    });
}

fn analyze(c: &mut Criterion) {
    let mut har = Vec::new();
    cassia_benches::recording(&mut har, 20_000_000).unwrap();
    let runner = Runner::new(&rules(), Mode::Analyze, &Config::default());
    let mut group = c.benchmark_group("analyze");
    group.throughput(Throughput::Bytes(har.len() as u64));
    group.bench_function("20 MB recording", |b| {
        b.iter(|| cassia_engine::analyze(har.as_slice(), None, &runner, "bench").unwrap());
    });
    group.finish();
}

criterion_group! {
    name = benches;
    config = Criterion::default().sample_size(20);
    targets = lint, analyze
}
criterion_main!(benches);
