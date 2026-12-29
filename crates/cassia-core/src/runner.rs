//! Applies rules to exchanges.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use http::HeaderName;
use rayon::prelude::*;

use crate::config::Config;
use crate::report::{Finding, Report, RuleResult, Severity};
use crate::rule::{BatchChecker, Mode, Rule, RuleMeta, RuleSet, Side, Strength, Summary};
use crate::{Exchange, Origin};

/// Exchanges per unit of parallel work.
const CHUNK: usize = 128;
/// Different findings kept per rule; further ones are only counted.
const MAX_FINDINGS: usize = 1000;
/// Keys a comparing rule remembers.
const MAX_KEYS: usize = 50_000;
/// Different exchanges a comparing rule remembers per key.
const MAX_PER_KEY: usize = 16;

struct Active {
    rule: Arc<dyn Rule>,
    severity: Severity,
}

struct ActiveBatch {
    checker: Arc<dyn BatchChecker>,
    /// Index in the checker, and severity.
    rules: Vec<(u32, Severity)>,
    /// Number of the first rule in a tally.
    base: usize,
}

/// Runs a set of rules in one mode.
pub struct Runner {
    mode: Mode,
    rules: Vec<Active>,
    batch: Vec<ActiveBatch>,
    /// Rules without a needed field, by status code.
    by_status: Vec<Vec<u32>>,
    /// Rules that need a field in the request or the response.
    by_request: HashMap<HeaderName, Vec<u32>>,
    by_response: HashMap<HeaderName, Vec<u32>>,
}

#[derive(Clone, Default)]
struct Hits {
    count: u64,
    positions: Vec<u64>,
}

type Groups = BTreeMap<(u32, String), Vec<Summary>>;

/// Intermediate results; two of them can be added.
#[derive(Clone, Default)]
pub struct Tally {
    exchanges: u64,
    applied: Vec<u64>,
    failed: Vec<u64>,
    findings: BTreeMap<(u32, String, String), Hits>,
    kinds: HashMap<u32, usize>,
    groups: Groups,
    full: bool,
    problems: Vec<String>,
}

impl Tally {
    fn applied(&mut self, rule: usize) {
        bump(&mut self.applied, rule, 1);
    }

    fn violation(&mut self, rule: usize, place: String, message: String, positions: &[u64]) {
        bump(&mut self.failed, rule, 1);
        self.hit((rule as u32, place, message), 1, positions);
    }

    fn hit(&mut self, key: (u32, String, String), count: u64, positions: &[u64]) {
        let kinds = self.kinds.entry(key.0).or_default();
        if !self.findings.contains_key(&key) {
            if *kinds >= MAX_FINDINGS {
                return;
            }
            *kinds += 1;
        }
        let hits = self.findings.entry(key).or_default();
        hits.count += count;
        let free = 3usize.saturating_sub(hits.positions.len());
        hits.positions.extend(positions.iter().take(free));
    }

    fn remember(&mut self, key: (u32, String), summaries: Vec<Summary>) {
        if !self.groups.contains_key(&key) && self.groups.len() >= MAX_KEYS {
            self.full = true;
            return;
        }
        let all = self.groups.entry(key).or_default();
        for s in summaries {
            // Only what differs matters for a comparison.
            let known =
                |o: &Summary| (&o.method, o.status, &o.data) == (&s.method, s.status, &s.data);
            if all.len() < MAX_PER_KEY && !all.iter().any(known) {
                all.push(s);
            }
        }
    }

    /// Adds the results of later exchanges.
    pub fn merge(mut self, other: Self) -> Self {
        self.exchanges += other.exchanges;
        for (mine, theirs) in [
            (&mut self.applied, other.applied),
            (&mut self.failed, other.failed),
        ] {
            for (rule, n) in theirs.into_iter().enumerate() {
                bump(mine, rule, n);
            }
        }
        for (key, hits) in other.findings {
            self.hit(key, hits.count, &hits.positions);
        }
        for (key, summaries) in other.groups {
            self.remember(key, summaries);
        }
        self.full |= other.full;
        for problem in other.problems {
            self.problem(problem);
        }
        self
    }

    /// Records that something could not be checked.
    pub fn problem(&mut self, problem: impl Into<String>) {
        let problem = problem.into();
        if !self.problems.contains(&problem) {
            self.problems.push(problem);
        }
    }

    /// Number of exchanges so far.
    pub fn exchanges(&self) -> u64 {
        self.exchanges
    }
}

fn bump(counts: &mut Vec<u64>, at: usize, n: u64) {
    if counts.len() <= at {
        counts.resize(at + 1, 0);
    }
    counts[at] += n;
}

impl Runner {
    /// Prepares the rules that work in this mode and are not switched off.
    pub fn new(set: &RuleSet, mode: Mode, config: &Config) -> Self {
        let severity = |meta: &RuleMeta| {
            let name = meta.id.split('/').next().unwrap_or_default();
            // Plugins are listed in the configuration, so they are wanted.
            let wanted = config.sets.is_empty() || config.sets.iter().any(|s| s == name);
            let default = match meta.strength {
                Strength::Must => Severity::Error,
                Strength::Should => Severity::Warning,
            };
            let level = config.level(&meta.id);
            let severity = level.map_or(Some(default), |l| l.severity());
            severity.filter(|_| meta.runs_in(mode)).map(|s| (s, wanted))
        };
        let mut runner = Self {
            mode,
            rules: Vec::new(),
            batch: Vec::new(),
            by_status: vec![Vec::new(); 1000],
            by_request: HashMap::new(),
            by_response: HashMap::new(),
        };
        for rule in &set.rules {
            let Some((severity, true)) = severity(rule.meta()) else {
                continue;
            };
            let id = runner.rules.len() as u32;
            let meta = rule.meta();
            match &meta.trigger {
                Some((side, name)) => {
                    let table = match side {
                        Side::Request => &mut runner.by_request,
                        Side::Response => &mut runner.by_response,
                    };
                    let name = HeaderName::try_from(name.as_str()).expect("made from a name");
                    table.entry(name).or_default().push(id);
                }
                None => {
                    for (status, rules) in runner.by_status.iter_mut().enumerate() {
                        let status = status as u16;
                        let within = |(a, b): &(u16, u16)| (*a..=*b).contains(&status);
                        if meta.statuses.is_empty() || meta.statuses.iter().any(within) {
                            rules.push(id);
                        }
                    }
                }
            }
            let rule = rule.clone();
            runner.rules.push(Active { rule, severity });
        }
        let mut base = runner.rules.len();
        for checker in &set.batch {
            let metas = checker.metas().iter().enumerate();
            let rules: Vec<_> = metas
                .filter_map(|(i, m)| severity(m).map(|(s, _)| (i as u32, s)))
                .collect();
            let count = rules.len();
            if count > 0 {
                let checker = checker.clone();
                runner.batch.push(ActiveBatch {
                    checker,
                    rules,
                    base,
                });
            }
            base += count;
        }
        runner
    }

    /// Whether any rule needs a real connection.
    pub fn needs_wire(&self) -> bool {
        self.rules.iter().any(|r| r.rule.meta().wire)
    }

    /// Applies the rules in this process to one exchange.
    pub fn check(&self, x: &Exchange, tally: &mut Tally) {
        tally.exchanges += 1;
        let general = self
            .by_status
            .get(x.status as usize)
            .unwrap_or(&self.by_status[0]);
        for id in general {
            self.apply(*id, x, tally);
        }
        for (table, message) in [
            (&self.by_request, &x.request),
            (&self.by_response, &x.response),
        ] {
            if table.is_empty() {
                continue;
            }
            for (i, h) in message.headers.iter().enumerate() {
                let Some(rules) = table.get(&h.name) else {
                    continue;
                };
                if message
                    .headers
                    .iter()
                    .take(i)
                    .any(|earlier| earlier.name == h.name)
                {
                    continue;
                }
                for id in rules {
                    self.apply(*id, x, tally);
                }
            }
        }
    }

    fn apply(&self, id: u32, x: &Exchange, tally: &mut Tally) {
        let rule = &self.rules[id as usize].rule;
        let meta = rule.meta();
        if (meta.wire && x.origin == Origin::InProcess) || !meta.matches(x) || !rule.applies(x) {
            return;
        }
        if let Some((key, summary)) = rule.summarize(x) {
            tally.remember((id, key), vec![summary]);
            return;
        }
        tally.applied(id as usize);
        if let Err(message) = rule.check(x) {
            let positions = x.position.as_slice();
            tally.violation(id as usize, x.place(), message, positions);
        }
    }

    /// Applies all rules to a batch, using all cores.
    pub fn check_all(&self, batch: &[Exchange]) -> Tally {
        let native = || {
            batch
                .par_chunks(CHUNK)
                .map(|chunk| {
                    let mut tally = Tally::default();
                    chunk.iter().for_each(|x| self.check(x, &mut tally));
                    tally
                })
                .reduce(Tally::default, Tally::merge)
        };
        if self.batch.is_empty() {
            return native();
        }
        let (native, elsewhere) = rayon::join(native, || {
            let all = self.batch.par_iter().map(|b| b.check(batch));
            all.reduce(Tally::default, Tally::merge)
        });
        native.merge(elsewhere)
    }

    /// Makes the report. The order of the exchanges' arrival in parallel
    /// work does not matter: everything is sorted.
    pub fn finish(&self, mut tally: Tally, source: &str) -> Report {
        for ((id, _), all) in std::mem::take(&mut tally.groups) {
            let rule = &self.rules[id as usize].rule;
            if all.len() < 2 {
                continue;
            }
            tally.applied(id as usize);
            if let Err(message) = rule.compare(&all) {
                let last = &all[all.len() - 1];
                let positions: Vec<u64> = all.iter().filter_map(|s| s.position).collect();
                tally.violation(id as usize, last.place.clone(), message, &positions);
            }
        }
        let native = self.rules.iter().map(|r| (r.rule.meta(), r.severity));
        let batch = self.batch.iter().flat_map(|b| {
            let metas = b.checker.metas();
            b.rules.iter().map(|(i, s)| (&metas[*i as usize], *s))
        });
        let metas: Vec<(&RuleMeta, Severity)> = native.chain(batch).collect();
        let findings = tally
            .findings
            .into_iter()
            .map(|((id, place, message), hits)| {
                let (meta, severity) = metas[id as usize];
                Finding {
                    rule: meta.id.clone(),
                    severity,
                    place,
                    message,
                    count: hits.count,
                    positions: hits.positions,
                }
            });
        let mut findings: Vec<Finding> = findings.collect();
        findings.sort_by(|a, b| {
            let key = |f: &Finding| (f.rule.clone(), f.place.clone(), f.message.clone());
            b.severity
                .cmp(&a.severity)
                .then_with(|| key(a).cmp(&key(b)))
        });
        let count = |all: &[u64], i: usize| all.get(i).copied().unwrap_or(0);
        let mut rules: Vec<RuleResult> = metas
            .iter()
            .enumerate()
            .map(|(i, (meta, _))| RuleResult {
                id: meta.id.clone(),
                summary: meta.summary.clone(),
                source: meta.source.clone(),
                url: meta.url.clone(),
                strength: meta.strength,
                applied: count(&tally.applied, i),
                failed: count(&tally.failed, i),
            })
            .collect();
        rules.sort_by(|a, b| a.id.cmp(&b.id));
        let mut notes = Vec::new();
        if tally.full {
            notes.push(format!(
                "Rules that compare requests looked at the first {MAX_KEYS} different URLs only."
            ));
        }
        if tally.kinds.values().any(|n| *n >= MAX_FINDINGS) {
            notes.push(format!(
                "Some rules have more than {MAX_FINDINGS} different findings; the rest is only counted."
            ));
        }
        tally.problems.sort();
        Report {
            format: 1,
            mode: self.mode,
            source: source.to_string(),
            exchanges: tally.exchanges,
            findings,
            rules,
            notes,
            problems: tally.problems,
        }
    }
}

impl ActiveBatch {
    fn check(&self, batch: &[Exchange]) -> Tally {
        let mut tally = Tally::default();
        let active: Vec<u32> = self.rules.iter().map(|(i, _)| *i).collect();
        let result = match self.checker.check(batch, &active) {
            Ok(result) => result,
            Err(problem) => {
                tally.problem(problem);
                return tally;
            }
        };
        for (at, applied) in result.applied.iter().take(active.len()).enumerate() {
            let applied = u64::from(*applied).min(batch.len() as u64);
            bump(&mut tally.applied, self.base + at, applied);
        }
        for finding in result.findings {
            let rule = active.iter().position(|i| *i == finding.rule);
            // The other side is not trusted: ignore what cannot be.
            let (Some(rule), Some(x)) = (rule, batch.get(finding.exchange as usize)) else {
                tally.problem("a plugin reported a finding for something it was not given");
                continue;
            };
            let positions = x.position.as_slice();
            tally.violation(self.base + rule, x.place(), finding.message, positions);
        }
        tally
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::example;
    use crate::rule::{must, should};
    use http::header::{ALLOW, VARY};

    fn rules() -> RuleSet {
        [
            must("t/allow", "405 needs Allow")
                .status(&[405])
                .check(|x| {
                    x.response
                        .headers
                        .has(&ALLOW)
                        .then_some(())
                        .ok_or("missing".into())
                }),
            should("t/vary", "no star").on_response(&VARY).check(|x| {
                (!x.response.headers.list_has(&VARY, "*"))
                    .then_some(())
                    .ok_or("star".into())
            }),
            must("t/same", "same status").compare(
                |x| Some((x.target.clone(), vec![])),
                |all| {
                    all.windows(2)
                        .all(|w| w[0].status == w[1].status)
                        .then_some(())
                        .ok_or("differs".into())
                },
            ),
        ]
        .into_iter()
        .collect()
    }

    fn run(text: &str, config: &str) -> Report {
        let config = Config::parse(config).unwrap();
        let runner = Runner::new(&rules(), Mode::Analyze, &config);
        let xs = example::parse(text, Origin::Recorded).unwrap();
        runner.finish(runner.check_all(&xs), "test")
    }

    #[test]
    fn finds_and_counts() {
        let r = run(
            "GET /1 => 405 && GET /2 => 405 && GET /3 => 405 | Allow: GET && GET /3 => 200 | Vary: * | Vary: a",
            "",
        );
        let found: Vec<_> = r
            .findings
            .iter()
            .map(|f| (f.rule.as_str(), f.count))
            .collect();
        assert_eq!(found, [("t/allow", 2), ("t/same", 1), ("t/vary", 1)]);
        assert_eq!(r.rule("t/allow").unwrap().applied, 3);
        assert_eq!(r.rule("t/vary").unwrap().applied, 1);
        assert_eq!(r.findings[0].positions, [0, 1]);
    }

    #[test]
    fn respects_the_configuration() {
        let r = run("GET /1 => 405", "[rules]\n\"t/allow\" = \"off\"");
        assert!(r.findings.is_empty());
        let r = run("GET /1 => 405", "sets = [\"other\"]");
        assert!(r.rules.is_empty());
        let r = run("GET /1 => 405", "[rules]\n\"t/*\" = \"info\"");
        assert_eq!(r.worst(), Some(Severity::Info));
    }

    #[test]
    fn order_of_work_does_not_matter() {
        let text: Vec<String> = (0..2000)
            .map(|i| {
                format!(
                    "GET /p{} => {}",
                    i % 700,
                    if i % 3 == 0 { 405 } else { 200 }
                )
            })
            .collect();
        let text = text.join(" && ");
        let first = run(&text, "");
        for _ in 0..5 {
            assert_eq!(run(&text, ""), first);
        }
    }

    #[test]
    fn comparisons_see_a_late_difference() {
        let mut text = vec!["GET /a => 200"; 100];
        text.push("GET /a => 404");
        assert_eq!(run(&text.join(" && "), "").findings.len(), 1);
    }

    #[test]
    fn strange_status_codes_do_not_panic() {
        assert_eq!(run("GET / => 0 && GET / => 65535", "").exchanges, 2);
    }
}
