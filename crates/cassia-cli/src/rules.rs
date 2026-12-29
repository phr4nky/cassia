//! Which rules there are.

use std::collections::BTreeSet;
use std::fmt::Write;
use std::sync::Arc;
use std::time::Duration;

use cassia_core::config::{Config, Level};
use cassia_core::model::ApiModel;
use cassia_core::rule::{RuleSet, Strength};
use cassia_core::{RuleMeta, Severity};
use cassia_plugin::{Limits, Plugin};

/// The rules to run. Without a description there is nothing that the rules
/// about it could compare with.
pub fn to_run(config: &Config, model: Option<&Arc<ApiModel>>) -> Result<RuleSet, String> {
    let mut set = set(config, model)?;
    if model.is_none() {
        set.rules.retain(|r| set_of(&r.meta().id) != "openapi");
    }
    Ok(set)
}

/// The rules that a configuration asks for, including plugins.
fn set(config: &Config, model: Option<&Arc<ApiModel>>) -> Result<RuleSet, String> {
    let mut all = RuleSet::new();
    all.extend(cassia_rules_rfc9110::rules());
    all.extend(cassia_rules_hsts::rules());
    all.extend(cassia_rules_cookies::rules());
    all.extend(cassia_rules_openapi::rules(
        model.cloned().unwrap_or_default(),
    ));
    if !config.plugins.is_empty() {
        let program = std::env::current_exe().map_err(|e| e.to_string())?;
        for plugin in &config.plugins {
            let limits = Limits {
                time: Duration::from_secs(plugin.timeout),
                memory: plugin.memory.saturating_mul(1 << 20),
            };
            let plugin = Plugin::start(&plugin.path, &plugin.sha256, limits, &program)?;
            all.batch.push(Arc::new(plugin));
        }
    }

    let mut ids = BTreeSet::new();
    for meta in all.metas() {
        if !ids.insert(meta.id.clone()) {
            return Err(format!("there are two rules with the name `{}`", meta.id));
        }
    }
    let known: BTreeSet<&str> = ids.iter().map(|id| set_of(id)).collect();
    // A typing mistake must not silently switch checks off.
    for name in &config.sets {
        if !known.contains(name.as_str()) {
            return Err(format!(
                "there is no rule set `{name}`; there are {}",
                join(&known)
            ));
        }
    }
    for name in config.rules.keys() {
        let fine = match name.strip_suffix("/*") {
            Some(set) => known.contains(set),
            None => name == "*" || ids.contains(name),
        };
        if !fine {
            return Err(format!("there is no rule `{name}`{}", similar(name, &ids)));
        }
    }
    if !config.sets.is_empty() {
        let wanted = |id: &str| config.sets.iter().any(|s| s == set_of(id));
        all.rules.retain(|r| wanted(&r.meta().id));
        // A plugin is listed on purpose, so its rules always run.
    }
    Ok(all)
}

fn set_of(id: &str) -> &str {
    id.split('/').next().unwrap_or(id)
}

fn join(names: &BTreeSet<&str>) -> String {
    names.iter().copied().collect::<Vec<_>>().join(", ")
}

/// Suggests rules that share a word with the given name.
fn similar(name: &str, ids: &BTreeSet<String>) -> String {
    let words: Vec<&str> = name
        .rsplit('/')
        .next()
        .unwrap_or(name)
        .split('-')
        .filter(|w| w.len() > 2)
        .collect();
    let mut close: Vec<(usize, &String)> = ids
        .iter()
        .map(|id| (words.iter().filter(|w| id.contains(**w)).count(), id))
        .filter(|(n, _)| *n > 0)
        .collect();
    close.sort_by_key(|(n, _)| std::cmp::Reverse(*n));
    let names: Vec<_> = close
        .iter()
        .take(3)
        .map(|(_, id)| format!("`{id}`"))
        .collect();
    if names.is_empty() {
        "; see `cassia rules list`".into()
    } else {
        format!("; did you mean {}?", names.join(" or "))
    }
}

fn level(config: &Config, meta: &RuleMeta) -> &'static str {
    match config.level(&meta.id) {
        Some(Level::Off) => "off",
        Some(level) => match level.severity() {
            Some(Severity::Error) => "error",
            Some(Severity::Warning) => "warning",
            _ => "info",
        },
        None if meta.strength == Strength::Must => "error",
        None => "warning",
    }
}

/// Lists the rules.
pub fn list(config: &Config, json: bool) -> Result<String, String> {
    let set = set(config, None)?;
    let mut metas: Vec<&RuleMeta> = set.metas().collect();
    metas.sort_by(|a, b| a.id.cmp(&b.id));
    if json {
        return serde_json::to_string_pretty(&metas)
            .map(|t| t + "\n")
            .map_err(|e| e.to_string());
    }
    let width = metas.iter().map(|m| m.id.len()).max().unwrap_or(0);
    let mut out = String::new();
    for m in &metas {
        let _ = writeln!(
            out,
            "{:width$}  {:7}  {}",
            m.id,
            level(config, m),
            m.summary
        );
    }
    let _ = writeln!(
        out,
        "\n{} rules. `cassia explain <rule>` tells more about one.",
        metas.len()
    );
    Ok(out)
}

/// Explains one rule.
pub fn explain(config: &Config, id: &str) -> Result<String, String> {
    let set = set(config, None)?;
    let Some(m) = set.metas().find(|m| m.id == id) else {
        let ids = set.metas().map(|m| m.id.clone()).collect();
        return Err(format!("there is no rule `{id}`{}", similar(id, &ids)));
    };
    let modes: Vec<String> = m
        .modes
        .iter()
        .map(|mode| format!("{mode:?}").to_lowercase())
        .collect();
    let mut out = format!("{}\n\n{}\n\n", m.id, m.summary);
    if !m.source.is_empty() {
        let _ = writeln!(out, "Source:  {}\n         {}", m.source, m.url);
    }
    let _ = writeln!(out, "Level:   {}", level(config, m));
    let _ = writeln!(out, "Modes:   {}", modes.join(", "));
    for (title, examples) in [("Fine", &m.good), ("Wrong", &m.bad)] {
        if !examples.is_empty() {
            let _ = writeln!(out, "\n{title}:");
        }
        for example in examples {
            let _ = writeln!(out, "  {example}");
        }
    }
    let _ = writeln!(
        out,
        "\nTo change it, add this to cassia.toml:\n  [rules]\n  \"{}\" = \"off\"  # or info, warning, error",
        m.id
    );
    Ok(out)
}
