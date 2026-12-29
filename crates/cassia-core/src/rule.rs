//! Rules: what they check, when, and how to write one.
//!
//! ```
//! use cassia_core::rule::{RuleSet, must};
//! use http::header::WWW_AUTHENTICATE;
//!
//! let rule = must("acme/challenge", "A 401 response needs a challenge.")
//!     .status(&[401])
//!     .check(|x| match x.response.headers.has(&WWW_AUTHENTICATE) {
//!         true => Ok(()),
//!         false => Err("WWW-Authenticate is missing".into()),
//!     })
//!     .good("GET / => 401 | WWW-Authenticate: Basic realm=\"a\"")
//!     .bad("GET / => 401");
//! let mut rules = RuleSet::new();
//! rules.add(rule);
//! ```

use std::ops::BitOr;
use std::sync::Arc;

use http::{HeaderName, Method};
use serde::{Deserialize, Serialize};

use crate::Exchange;

/// What a run looks at.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// An API description.
    Lint,
    /// A running application.
    Test,
    /// Recorded traffic.
    Analyze,
}

/// A set of [`Mode`]s.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Modes(pub u8);

/// Only [`Mode::Lint`].
pub const LINT: Modes = Modes(1);
/// Only [`Mode::Test`].
pub const TEST: Modes = Modes(2);
/// Only [`Mode::Analyze`].
pub const ANALYZE: Modes = Modes(4);
/// Every mode.
pub const ALL: Modes = Modes(7);
/// Everything but descriptions.
pub const TRAFFIC: Modes = Modes(6);

impl BitOr for Modes {
    type Output = Self;
    fn bitor(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

impl Modes {
    /// Whether the set has this mode.
    pub fn has(self, mode: Mode) -> bool {
        let bit = match mode {
            Mode::Lint => 1,
            Mode::Test => 2,
            Mode::Analyze => 4,
        };
        self.0 & bit != 0
    }

    /// The modes in the set.
    pub fn iter(self) -> impl Iterator<Item = Mode> {
        let all = [Mode::Lint, Mode::Test, Mode::Analyze];
        all.into_iter().filter(move |m| self.has(*m))
    }
}

/// How strong the requirement behind a rule is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Strength {
    /// `MUST` and `MUST NOT`: an error by default.
    Must,
    /// `SHOULD` and `SHOULD NOT`: a warning by default.
    Should,
}

/// Who has to fulfill the requirement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// The server that answers.
    Server,
    /// The sender of the request. Not checked in tests, where that is Cassia.
    Client,
    /// Whoever sends the message.
    Sender,
}

/// Whether a rule needs a field in the request or in the response.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Side {
    /// The request.
    Request,
    /// The response.
    Response,
}

/// Everything about a rule except its code.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RuleMeta {
    /// Set and name: `rfc9110/status-401-challenge`.
    pub id: String,
    /// The requirement in one sentence.
    pub summary: String,
    /// Where it is written: `RFC 9110, section 15.5.2`.
    pub source: String,
    /// Link to the source.
    pub url: String,
    /// Requirements it checks, e.g. `15.5.2#1`.
    pub covers: Vec<String>,
    /// Strength of the requirement.
    pub strength: Strength,
    /// Who has to fulfill it.
    pub role: Role,
    /// Modes it works in.
    pub modes: Modes,
    /// Whether it judges things only a real connection adds.
    pub wire: bool,
    /// Methods it is limited to; empty for all.
    pub methods: Vec<String>,
    /// Status codes it is limited to, as inclusive ranges; empty for all.
    pub statuses: Vec<(u16, u16)>,
    /// A field that must be present for the rule to apply.
    pub trigger: Option<(Side, String)>,
    /// Exchanges that fulfill it, see [`crate::example`].
    pub good: Vec<String>,
    /// Exchanges that violate it.
    pub bad: Vec<String>,
}

impl RuleMeta {
    /// Whether methods, status codes and the needed field fit.
    pub fn matches(&self, x: &Exchange) -> bool {
        let method = self.methods.is_empty() || self.methods.iter().any(|m| x.method == **m);
        let status = self.statuses.is_empty()
            || self
                .statuses
                .iter()
                .any(|(a, b)| (*a..=*b).contains(&x.status));
        let trigger = || match &self.trigger {
            None => true,
            Some((side, name)) => {
                let message = match side {
                    Side::Request => &x.request,
                    Side::Response => &x.response,
                };
                message.headers.iter().any(|h| h.name == name.as_str())
            }
        };
        method && status && trigger()
    }

    /// Whether it can judge an exchange in this mode at all.
    pub fn runs_in(&self, mode: Mode) -> bool {
        self.modes.has(mode) && !(mode == Mode::Test && self.role == Role::Client)
    }
}

/// What a comparing rule remembers of an exchange.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Summary {
    /// The method.
    pub method: Method,
    /// The status code.
    pub status: u16,
    /// Where it was.
    pub place: String,
    /// Position in the source.
    pub position: Option<u64>,
    /// What the rule needs to compare.
    pub data: Vec<String>,
}

/// The result of a check: fine, or what is wrong.
pub type Check = Result<(), String>;

/// A conformance rule.
///
/// Most rules are written with [`must`] and [`should`].
pub trait Rule: Send + Sync {
    /// Its description.
    fn meta(&self) -> &RuleMeta;

    /// Whether the requirement concerns this exchange. Methods, status codes
    /// and the needed field were already compared.
    fn applies(&self, x: &Exchange) -> bool;

    /// Judges an exchange that the rule applies to.
    fn check(&self, x: &Exchange) -> Check;

    /// For rules that compare exchanges: a key and what to remember.
    fn summarize(&self, _x: &Exchange) -> Option<(String, Summary)> {
        None
    }

    /// Judges the exchanges that have the same key.
    fn compare(&self, _all: &[Summary]) -> Check {
        Ok(())
    }
}

type Predicate = Box<dyn Fn(&Exchange) -> bool + Send + Sync>;
type CheckFn = Box<dyn Fn(&Exchange) -> Check + Send + Sync>;
type SummarizeFn = Box<dyn Fn(&Exchange) -> Option<(String, Vec<String>)> + Send + Sync>;
type CompareFn = Box<dyn Fn(&[Summary]) -> Check + Send + Sync>;

/// A rule made of closures.
pub struct RuleDef {
    meta: RuleMeta,
    when: Option<Predicate>,
    check: Option<CheckFn>,
    group: Option<(SummarizeFn, CompareFn)>,
}

/// Starts a rule for a `MUST` or `MUST NOT`.
pub fn must(id: &str, summary: &str) -> RuleDef {
    RuleDef::new(id, summary, Strength::Must)
}

/// Starts a rule for a `SHOULD` or `SHOULD NOT`.
pub fn should(id: &str, summary: &str) -> RuleDef {
    RuleDef::new(id, summary, Strength::Should)
}

impl RuleDef {
    fn new(id: &str, summary: &str, strength: Strength) -> Self {
        let meta = RuleMeta {
            id: id.into(),
            summary: summary.into(),
            source: String::new(),
            url: String::new(),
            covers: Vec::new(),
            strength,
            role: Role::Server,
            modes: ALL,
            wire: false,
            methods: Vec::new(),
            statuses: Vec::new(),
            trigger: None,
            good: Vec::new(),
            bad: Vec::new(),
        };
        Self {
            meta,
            when: None,
            check: None,
            group: None,
        }
    }

    /// Names the text the rule comes from and links to it.
    pub fn source(mut self, source: &str, url: &str) -> Self {
        (self.meta.source, self.meta.url) = (source.into(), url.into());
        self
    }

    /// The requirements it checks.
    pub fn covers(mut self, ids: &[&str]) -> Self {
        self.meta.covers = ids.iter().map(|s| s.to_string()).collect();
        self
    }

    /// The sender of the request has to fulfill it.
    pub fn client(mut self) -> Self {
        self.meta.role = Role::Client;
        self
    }

    /// The sender of either message has to fulfill it.
    pub fn sender(mut self) -> Self {
        self.meta.role = Role::Sender;
        self
    }

    /// Limits it to some modes.
    pub fn modes(mut self, modes: Modes) -> Self {
        self.meta.modes = modes;
        self
    }

    /// It judges things only a real connection adds.
    pub fn wire(mut self) -> Self {
        self.meta.wire = true;
        self
    }

    /// Limits it to some methods.
    pub fn methods(mut self, methods: &[&str]) -> Self {
        self.meta.methods = methods.iter().map(|m| m.to_string()).collect();
        self
    }

    /// Limits it to some status codes.
    pub fn status(mut self, codes: &[u16]) -> Self {
        self.meta.statuses.extend(codes.iter().map(|c| (*c, *c)));
        self
    }

    /// Limits it to a class of status codes; several classes add up.
    pub fn class(mut self, class: u16) -> Self {
        self.meta.statuses.push((class * 100, class * 100 + 99));
        self
    }

    /// Limits it to requests with this field.
    pub fn on_request(mut self, name: &HeaderName) -> Self {
        self.meta.trigger = Some((Side::Request, name.to_string()));
        self
    }

    /// Limits it to responses with this field.
    pub fn on_response(mut self, name: &HeaderName) -> Self {
        self.meta.trigger = Some((Side::Response, name.to_string()));
        self
    }

    /// A further condition for the rule to apply. It selects; it never
    /// means a violation. Several conditions must all hold.
    pub fn when(mut self, f: impl Fn(&Exchange) -> bool + Send + Sync + 'static) -> Self {
        self.when = Some(match self.when.take() {
            Some(before) => Box::new(move |x| before(x) && f(x)),
            None => Box::new(f),
        });
        self
    }

    /// Judges the exchanges it applies to.
    pub fn check(mut self, f: impl Fn(&Exchange) -> Check + Send + Sync + 'static) -> Self {
        self.check = Some(Box::new(f));
        self
    }

    /// Compares exchanges with the same key instead of judging each one.
    /// Keep the remembered data small.
    pub fn compare(
        mut self,
        summarize: impl Fn(&Exchange) -> Option<(String, Vec<String>)> + Send + Sync + 'static,
        compare: impl Fn(&[Summary]) -> Check + Send + Sync + 'static,
    ) -> Self {
        self.group = Some((Box::new(summarize), Box::new(compare)));
        self
    }

    /// Adds an exchange that fulfills the rule.
    pub fn good(mut self, example: &str) -> Self {
        self.meta.good.push(example.into());
        self
    }

    /// Adds an exchange that violates the rule.
    pub fn bad(mut self, example: &str) -> Self {
        self.meta.bad.push(example.into());
        self
    }
}

impl Rule for RuleDef {
    fn meta(&self) -> &RuleMeta {
        &self.meta
    }

    fn applies(&self, x: &Exchange) -> bool {
        self.when.as_ref().is_none_or(|f| f(x))
    }

    fn check(&self, x: &Exchange) -> Check {
        self.check.as_ref().map_or(Ok(()), |f| f(x))
    }

    fn summarize(&self, x: &Exchange) -> Option<(String, Summary)> {
        let (key, data) = (self.group.as_ref()?.0)(x)?;
        let summary = Summary {
            method: x.method.clone(),
            status: x.status,
            place: x.place(),
            position: x.position,
            data,
        };
        Some((key, summary))
    }

    fn compare(&self, all: &[Summary]) -> Check {
        self.group.as_ref().map_or(Ok(()), |(_, f)| f(all))
    }
}

/// A violation found by a [`BatchChecker`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchFinding {
    /// Index of the rule in [`BatchChecker::metas`].
    pub rule: u32,
    /// Index of the exchange in the batch.
    pub exchange: u32,
    /// What is wrong.
    pub message: String,
}

/// What a [`BatchChecker`] says about a batch.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BatchResult {
    /// How many exchanges each active rule applied to, in their order.
    pub applied: Vec<u32>,
    /// The violations.
    pub findings: Vec<BatchFinding>,
}

/// Rules that run elsewhere, such as in a plugin's process, and therefore
/// get many exchanges at once.
pub trait BatchChecker: Send + Sync {
    /// The rules.
    fn metas(&self) -> &[RuleMeta];

    /// Judges a batch with the rules at these indices.
    fn check(&self, batch: &[Exchange], active: &[u32]) -> Result<BatchResult, String>;
}

/// Rules to run.
#[derive(Clone, Default)]
pub struct RuleSet {
    /// Rules in this process.
    pub rules: Vec<Arc<dyn Rule>>,
    /// Rules that run elsewhere.
    pub batch: Vec<Arc<dyn BatchChecker>>,
}

impl RuleSet {
    /// No rules.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a rule.
    pub fn add(&mut self, rule: impl Rule + 'static) -> &mut Self {
        self.rules.push(Arc::new(rule));
        self
    }

    /// Adds all rules of another set.
    pub fn extend(&mut self, other: RuleSet) -> &mut Self {
        self.rules.extend(other.rules);
        self.batch.extend(other.batch);
        self
    }

    /// The descriptions of all rules.
    pub fn metas(&self) -> impl Iterator<Item = &RuleMeta> {
        let native = self.rules.iter().map(|r| r.meta());
        native.chain(self.batch.iter().flat_map(|b| b.metas()))
    }
}

impl FromIterator<RuleDef> for RuleSet {
    fn from_iter<T: IntoIterator<Item = RuleDef>>(iter: T) -> Self {
        let mut set = Self::new();
        for rule in iter {
            set.add(rule);
        }
        set
    }
}
