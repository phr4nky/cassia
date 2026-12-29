//! `cassia.toml`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::Severity;

/// The settings of a project.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Config {
    /// OpenAPI description.
    pub spec: Option<PathBuf>,
    /// Base URL for `cassia test`.
    pub target: Option<String>,
    /// Lowest severity that makes a run fail.
    pub fail_on: FailOn,
    /// Rule sets to use; all if empty.
    pub sets: Vec<String>,
    /// Severity per rule; `rfc9110/*` stands for a whole set.
    pub rules: BTreeMap<String, Level>,
    /// Settings for `cassia test`.
    pub test: TestConfig,
    /// Rules in native libraries.
    pub plugins: Vec<PluginConfig>,
}

/// Lowest severity that makes a run fail.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FailOn {
    /// Only errors.
    #[default]
    Error,
    /// Errors and warnings.
    Warning,
    /// Findings never fail a run.
    Never,
}

/// The severity of a rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    /// Do not run it.
    Off,
    /// Report without failing.
    Info,
    /// Report as warning.
    Warning,
    /// Report as error.
    Error,
}

impl Level {
    /// The severity, unless it is off.
    pub fn severity(self) -> Option<Severity> {
        match self {
            Self::Off => None,
            Self::Info => Some(Severity::Info),
            Self::Warning => Some(Severity::Warning),
            Self::Error => Some(Severity::Error),
        }
    }
}

/// Settings for `cassia test`.
#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct TestConfig {
    /// Also send requests that may change data.
    pub allow_writes: bool,
    /// Requests at the same time.
    pub concurrency: usize,
    /// Seconds to wait for a response.
    pub timeout: u64,
    /// Fields to add to each request. `${NAME}` is an environment variable.
    pub headers: BTreeMap<String, String>,
}

impl Default for TestConfig {
    fn default() -> Self {
        Self {
            allow_writes: false,
            concurrency: 8,
            timeout: 10,
            headers: BTreeMap::new(),
        }
    }
}

/// Rules in a native library.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct PluginConfig {
    /// The library file.
    pub path: PathBuf,
    /// Its expected SHA-256 in hexadecimal.
    pub sha256: String,
    /// Seconds a batch may take.
    #[serde(default = "PluginConfig::timeout")]
    pub timeout: u64,
    /// Memory limit in MiB.
    #[serde(default = "PluginConfig::memory")]
    pub memory: u64,
}

impl PluginConfig {
    fn timeout() -> u64 {
        10
    }
    fn memory() -> u64 {
        256
    }
}

impl Config {
    /// Parses the text of a configuration file.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut config: Self = toml::from_str(text).map_err(|e| e.to_string())?;
        for value in config.test.headers.values_mut() {
            *value = expand(value)?;
        }
        Ok(config)
    }

    /// Reads a file; paths in it are relative to its folder.
    pub fn load(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut config = Self::parse(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        let folder = path.parent().unwrap_or(Path::new(""));
        if let Some(spec) = &mut config.spec {
            *spec = folder.join(&*spec);
        }
        for plugin in &mut config.plugins {
            plugin.path = folder.join(&plugin.path);
        }
        Ok(config)
    }

    /// The level set for a rule; its own entry wins over the set's.
    pub fn level(&self, id: &str) -> Option<Level> {
        if let Some(level) = self.rules.get(id) {
            return Some(*level);
        }
        let set = id.split('/').next().unwrap_or_default();
        self.rules
            .get(&format!("{set}/*"))
            .or_else(|| self.rules.get("*"))
            .copied()
    }
}

fn expand(value: &str) -> Result<String, String> {
    let (mut out, mut rest) = (String::new(), value);
    while let Some(start) = rest.find("${") {
        let end = rest[start..]
            .find('}')
            .ok_or("a `${` in a header has no `}`")?;
        let name = &rest[start + 2..start + end];
        out.push_str(&rest[..start]);
        out.push_str(
            &std::env::var(name)
                .map_err(|_| format!("the environment variable {name} is not set"))?,
        );
        rest = &rest[start + end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels() {
        let c = Config::parse(
            "fail-on = \"warning\"\n[rules]\n\"rfc9110/*\" = \"info\"\n\"rfc9110/a\" = \"off\"",
        )
        .unwrap();
        assert_eq!(c.level("rfc9110/a"), Some(Level::Off));
        assert_eq!(c.level("rfc9110/b"), Some(Level::Info));
        assert_eq!(c.level("hsts/b"), None);
        assert!(Config::parse("tpyo = 1").is_err());
        assert!(expand("${CASSIA_SURELY_UNSET}").is_err());
    }
}
