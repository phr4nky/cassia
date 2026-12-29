//! HTTP conformance tests inside `cargo test`.
//!
//! ```
//! use axum::{Json, Router, routing::get};
//! use cassia_test::Cassia;
//!
//! # tokio::runtime::Runtime::new().unwrap().block_on(async {
//! let app: Router = Router::new().route("/hello", get(|| async { "hi" }));
//! let spec = r#"
//! openapi: 3.1.0
//! info: { title: Demo, version: "1" }
//! paths:
//!   /hello:
//!     get:
//!       responses:
//!         "200": { description: ok, content: { text/plain: {} } }
//! "#;
//! Cassia::from_text(spec).axum(app).run().await.assert_clean();
//! # });
//! ```
//!
//! The application is called directly. Only rules about what a connection
//! adds, such as `Date`, use a temporary port on this computer.

mod app;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use cassia_core::config::Config;
use cassia_core::model::ApiModel;
use cassia_core::rule::{Rule, RuleSet, Summary};
use cassia_core::{Exchange, Mode, Origin, Report, Runner, Severity, render};
use cassia_engine::Options;
use http::{HeaderName, HeaderValue};

pub use app::{App, AppBody, BoxError, Tower};
pub use cassia_core as core;

/// A conformance test that still needs an application.
pub struct Cassia {
    spec: Result<Arc<ApiModel>, String>,
    source: String,
    rules: RuleSet,
    config: Config,
    options: Options,
}

impl Cassia {
    /// Reads an OpenAPI description. A relative path starts at the folder of
    /// the package under test.
    pub fn new(spec: impl AsRef<Path>) -> Self {
        let folder = std::env::var_os("CARGO_MANIFEST_DIR")
            .map(PathBuf::from)
            .unwrap_or_default();
        let path = folder.join(spec.as_ref());
        let loaded = cassia_openapi::load(&path);
        Self::with(loaded, spec.as_ref().display().to_string())
    }

    /// Uses an OpenAPI description in JSON or YAML.
    pub fn from_text(spec: &str) -> Self {
        Self::with(cassia_openapi::parse(spec), "description".into())
    }

    fn with(loaded: Result<cassia_openapi::Loaded, String>, source: String) -> Self {
        let mut rules = cassia_rules_rfc9110::rules();
        rules.extend(cassia_rules_hsts::rules());
        rules.extend(cassia_rules_cookies::rules());
        Self {
            spec: loaded.map(|l| Arc::new(l.model)),
            source,
            rules,
            config: Config::default(),
            options: Options::default(),
        }
    }

    /// Uses the rule settings of a `cassia.toml`.
    pub fn config(mut self, path: impl AsRef<Path>) -> Self {
        let folder = std::env::var_os("CARGO_MANIFEST_DIR")
            .map(PathBuf::from)
            .unwrap_or_default();
        match Config::load(&folder.join(path)) {
            Ok(config) => {
                self.options.allow_writes |= config.test.allow_writes;
                self.options.concurrency = config.test.concurrency;
                for (name, value) in &config.test.headers {
                    self = self.header(name, value);
                }
                self.config = config;
            }
            Err(e) => self.spec = Err(e),
        }
        self
    }

    /// Adds an own rule.
    pub fn rule(mut self, rule: impl Rule + 'static) -> Self {
        self.rules.add(rule);
        self
    }

    /// Switches a rule off; `rfc9110/*` stands for a whole set.
    pub fn without(mut self, rule: &str) -> Self {
        self.config
            .rules
            .insert(rule.into(), cassia_core::config::Level::Off);
        self
    }

    /// Adds a field to every request, for example credentials.
    ///
    /// # Panics
    ///
    /// If name or value cannot be in a header field.
    pub fn header(mut self, name: &str, value: &str) -> Self {
        let name: HeaderName = name.parse().expect("a valid field name");
        let value: HeaderValue = value.parse().expect("a valid field value");
        self.options.headers.push(name, value);
        self
    }

    /// Also sends requests that may change data, such as POST and DELETE.
    pub fn allow_writes(mut self) -> Self {
        self.options.allow_writes = true;
        self
    }

    /// Tests an axum application.
    #[cfg(feature = "axum")]
    pub fn axum(self, router: axum::Router) -> Test<Tower<axum::Router, axum::body::Body>> {
        self.tower(router)
    }

    /// Tests a Phurax application.
    #[cfg(feature = "phurax")]
    pub fn phurax(self, router: phurax_http::Router) -> Test<app::Phurax> {
        self.app(app::Phurax(router))
    }

    /// Tests any tower service whose requests can be made from bytes.
    pub fn tower<S, B>(self, service: S) -> Test<Tower<S, B>>
    where
        Tower<S, B>: App,
    {
        self.app(Tower::new(service))
    }

    /// Tests anything that implements [`App`].
    pub fn app<A: App>(self, app: A) -> Test<A> {
        Test { setup: self, app }
    }
}

/// A conformance test that is ready to run.
pub struct Test<A> {
    setup: Cassia,
    app: A,
}

impl<A: App> Test<A> {
    /// Runs the test.
    ///
    /// # Panics
    ///
    /// If the description cannot be read or nothing could be sent.
    pub async fn run(self) -> Outcome {
        match self.try_run().await {
            Ok(outcome) => outcome,
            Err(e) => panic!("Cassia could not run: {e}"),
        }
    }

    /// Runs the test and returns what kept it from running.
    pub async fn try_run(self) -> Result<Outcome, String> {
        let Cassia {
            spec,
            source,
            mut rules,
            config,
            options,
        } = self.setup;
        let model = spec?;
        rules.extend(cassia_rules_openapi::rules(model.clone()));
        let runner = Runner::new(&rules, Mode::Test, &config);

        let direct = Arc::new(app::Direct(self.app.clone()));
        let (mut exchanges, notes, mut problems) =
            cassia_engine::collect(&model, direct, &options).await?;
        let mut tally = runner.check_all(&exchanges);
        if runner.needs_wire() {
            // Data was already changed once; that is enough.
            let reads = Options {
                allow_writes: false,
                ..options
            };
            let server = app::serve(self.app).await?;
            let client = cassia_engine::client::Client::new(
                &server.url,
                std::time::Duration::from_secs(10),
            )?;
            let (live, _, failed) =
                cassia_engine::collect(&model, Arc::new(client), &reads).await?;
            problems.extend(failed);
            tally = tally.merge(wire_rules(&rules, &config).check_all(&live));
            exchanges.extend(live);
        }
        problems.into_iter().for_each(|p| tally.problem(p));
        let mut report = runner.finish(tally, &source);
        report.notes.extend(notes);
        Ok(Outcome { report, exchanges })
    }
}

/// Only the rules about connections. The others keep their place, so that
/// both runners count in the same way.
fn wire_rules(rules: &RuleSet, config: &Config) -> Runner {
    let mut set = RuleSet::new();
    set.rules = rules
        .rules
        .iter()
        .map(|r| Arc::new(OnlyWire(r.clone())) as Arc<dyn Rule>)
        .collect();
    Runner::new(&set, Mode::Test, config)
}

struct OnlyWire(Arc<dyn Rule>);

impl Rule for OnlyWire {
    fn meta(&self) -> &cassia_core::RuleMeta {
        self.0.meta()
    }
    fn applies(&self, x: &Exchange) -> bool {
        self.meta().wire && x.origin == Origin::Live && self.0.applies(x)
    }
    fn check(&self, x: &Exchange) -> cassia_core::rule::Check {
        self.0.check(x)
    }
    fn summarize(&self, x: &Exchange) -> Option<(String, Summary)> {
        self.0.summarize(x)
    }
    fn compare(&self, all: &[Summary]) -> cassia_core::rule::Check {
        self.0.compare(all)
    }
}

/// The result of a test.
#[derive(Debug)]
pub struct Outcome {
    /// What was found.
    pub report: Report,
    /// The requests that were sent, with their responses.
    pub exchanges: Vec<Exchange>,
}

impl Outcome {
    /// Panics with a readable report if there are errors or if something
    /// could not be checked. Warnings are printed.
    ///
    /// # Panics
    ///
    /// If the application does not conform.
    #[track_caller]
    pub fn assert_clean(&self) {
        self.assert(Severity::Error);
    }

    /// Like [`Outcome::assert_clean`], but warnings count as well.
    ///
    /// # Panics
    ///
    /// If the application does not conform or does not follow a
    /// recommendation.
    #[track_caller]
    pub fn assert_no_warnings(&self) {
        self.assert(Severity::Warning);
    }

    #[track_caller]
    fn assert(&self, limit: Severity) {
        let text = render::text(&self.report, false);
        if self.report.worst() >= Some(limit) || !self.report.problems.is_empty() {
            panic!("the application does not conform\n{text}");
        }
        if !self.report.findings.is_empty() {
            eprintln!("{text}");
        }
    }
}
