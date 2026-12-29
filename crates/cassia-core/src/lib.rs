//! Core of the Cassia HTTP conformance framework.
//!
//! A [`Rule`] looks at one [`Exchange`]: a request and its response, taken
//! from an API description, a live server or a recording. The same rule
//! therefore works in all three [`Mode`]s. A [`Runner`] applies rules to many
//! exchanges in parallel and collects a [`Report`].

pub mod config;
pub mod example;
pub mod exchange;
pub mod grammar;
pub mod model;
pub mod redact;
pub mod render;
pub mod report;
pub mod rule;
pub mod runner;

pub use exchange::{Body, Exchange, Header, Headers, Message, Origin};
pub use report::{Finding, Report, Severity};
pub use rule::{BatchChecker, Mode, Modes, Role, Rule, RuleMeta, RuleSet, Strength, Summary};
pub use runner::{Runner, Tally};

pub use http;
