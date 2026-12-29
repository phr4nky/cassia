//! The `cassia` command.

mod capture;
mod rules;

use std::fs::File;
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use cassia_core::config::{Config, FailOn};
use cassia_core::model::ApiModel;
use cassia_core::{Mode, Report, Runner, Severity, render};
use cassia_engine::client::Client;
use clap::{Args, Parser, Subcommand, ValueEnum};
use http::{HeaderName, HeaderValue};

/// Checks HTTP APIs against the HTTP RFCs and their OpenAPI description.
///
/// Exit codes: 0 if everything is fine, 1 if there are findings, 2 if
/// something could not be checked.
#[derive(Parser)]
#[command(version, name = "cassia")]
struct Cli {
    /// Settings; `cassia.toml` in this folder is used if it exists.
    #[arg(long, global = true, value_name = "FILE")]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Check an OpenAPI description.
    Lint {
        /// The description, in YAML or JSON.
        spec: Option<PathBuf>,
        #[command(flatten)]
        output: Output,
    },
    /// Send requests to a running API and check its responses.
    ///
    /// Only GET, HEAD and OPTIONS are sent unless writes are allowed.
    Test {
        /// The description, in YAML or JSON.
        spec: Option<PathBuf>,
        /// Base URL of the API.
        #[arg(long, value_name = "URL")]
        target: Option<String>,
        /// Also send requests that may change data, such as POST and DELETE.
        #[arg(long)]
        allow_writes: bool,
        /// Add a field to each request, like `Name: value`.
        #[arg(long, value_name = "FIELD")]
        header: Vec<String>,
        #[command(flatten)]
        output: Output,
    },
    /// Check recorded traffic.
    Analyze {
        /// A HAR file, or `-` for the standard input.
        recording: PathBuf,
        /// Also check the traffic against this description.
        #[arg(long, value_name = "FILE")]
        spec: Option<PathBuf>,
        #[command(flatten)]
        output: Output,
    },
    /// Record traffic with a local reverse proxy, until Ctrl-C.
    Capture(capture::Arguments),
    /// Show the available rules.
    Rules {
        #[command(subcommand)]
        command: RulesCommand,
    },
    /// Explain a rule.
    Explain {
        /// Its name, like `rfc9110/valid-etag`.
        rule: String,
    },
}

#[derive(Subcommand)]
enum RulesCommand {
    /// List all rules with their level.
    List {
        /// Print JSON with all details.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Args)]
struct Output {
    /// Format of the report.
    #[arg(long, value_enum, default_value_t)]
    format: Format,
    /// Write the report to a file.
    #[arg(long, value_name = "FILE")]
    output: Option<PathBuf>,
    /// Lowest severity that makes the run fail.
    #[arg(long, value_enum)]
    fail_on: Option<Limit>,
}

#[derive(Clone, Copy, Default, ValueEnum)]
enum Format {
    /// For people.
    #[default]
    Text,
    /// For programs.
    Json,
    /// For code scanning services.
    Sarif,
}

#[derive(Clone, Copy, ValueEnum)]
enum Limit {
    /// Only errors.
    Error,
    /// Errors and warnings.
    Warning,
    /// Findings never fail the run.
    Never,
}

fn main() -> ExitCode {
    // A process for a plugin must do nothing else.
    cassia_plugin::run_if_worker();
    match run(Cli::parse()) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("cassia: {e}");
            ExitCode::from(2)
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode, String> {
    let default = Path::new("cassia.toml");
    let config = match &cli.config {
        Some(path) => Config::load(path)?,
        None if default.exists() => Config::load(default)?,
        None => Config::default(),
    };
    match cli.command {
        Command::Lint { spec, output } => {
            let spec = spec
                .or(config.spec.clone())
                .ok_or("which description? Give a file or set `spec` in cassia.toml")?;
            let (model, notes) = load(&spec)?;
            let set = rules::to_run(&config, Some(&model))?;
            let runner = Runner::new(&set, Mode::Lint, &config);
            let mut report = cassia_engine::lint(&model, &runner, &spec.display().to_string());
            report.notes.extend(notes);
            output.finish(&report, &config)
        }
        Command::Test {
            spec,
            target,
            allow_writes,
            header,
            output,
        } => {
            let spec = spec
                .or(config.spec.clone())
                .ok_or("which description? Give a file or set `spec` in cassia.toml")?;
            let target = target
                .or(config.target.clone())
                .ok_or("which API? Use --target or set `target` in cassia.toml")?;
            let (model, notes) = load(&spec)?;
            let set = rules::to_run(&config, Some(&model))?;
            let runner = Runner::new(&set, Mode::Test, &config);
            let mut options = cassia_engine::Options {
                allow_writes: allow_writes || config.test.allow_writes,
                concurrency: config.test.concurrency,
                ..Default::default()
            };
            let given = header.iter().map(|h| {
                h.split_once(':')
                    .ok_or("a header must look like `Name: value`")
            });
            let given = given.collect::<Result<Vec<_>, _>>()?;
            let configured = config
                .test
                .headers
                .iter()
                .map(|(n, v)| (n.as_str(), v.as_str()));
            for (name, value) in configured.chain(given) {
                // The value may be a secret, so it is not in the message.
                let wrong = || format!("the header `{name}` is not valid");
                let field: HeaderName = name.trim().parse().map_err(|_| wrong())?;
                let mut value: HeaderValue = value.trim().parse().map_err(|_| wrong())?;
                value.set_sensitive(true);
                options.headers.push(field, value);
            }
            let client = Arc::new(Client::new(
                &target,
                Duration::from_secs(config.test.timeout),
            )?);
            let source = cassia_core::redact::target(&target);
            let test = cassia_engine::test(&model, client, &runner, &options, &source);
            let mut report = runtime()?.block_on(test)?;
            report.notes.extend(notes);
            output.finish(&report, &config)
        }
        Command::Analyze {
            recording,
            spec,
            output,
        } => {
            let (model, notes) = match spec.or(config.spec.clone()) {
                Some(spec) => load(&spec).map(|(m, n)| (Some(m), n))?,
                None => (None, Vec::new()),
            };
            let set = rules::to_run(&config, model.as_ref())?;
            let runner = Runner::new(&set, Mode::Analyze, &config);
            let name = recording.display().to_string();
            let input: Box<dyn Read + Send> = match name.as_str() {
                "-" => Box::new(io::stdin()),
                _ => Box::new(File::open(&recording).map_err(|e| format!("{name}: {e}"))?),
            };
            let mut report = cassia_engine::analyze(input, model.as_ref(), &runner, &name)
                .map_err(|e| format!("{name}: {e}"))?;
            report.notes.extend(notes);
            output.finish(&report, &config)
        }
        Command::Capture(arguments) => capture::run(arguments, &config),
        Command::Rules {
            command: RulesCommand::List { json },
        } => {
            print(&rules::list(&config, json)?)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Explain { rule } => {
            print(&rules::explain(&config, &rule)?)?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

/// Loads a description.
fn load(path: &Path) -> Result<(Arc<ApiModel>, Vec<String>), String> {
    let loaded = cassia_openapi::load(path)?;
    Ok((Arc::new(loaded.model), loaded.notes))
}

fn runtime() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Runtime::new().map_err(|e| e.to_string())
}

/// Prints text. A reader that has seen enough, like `head`, is no problem.
fn print(text: &str) -> Result<(), String> {
    match io::stdout().write_all(text.as_bytes()) {
        Err(e) if e.kind() != io::ErrorKind::BrokenPipe => Err(e.to_string()),
        _ => Ok(()),
    }
}

impl Output {
    /// Writes the report and tells how the program should end.
    fn finish(&self, report: &Report, config: &Config) -> Result<ExitCode, String> {
        let color = self.output.is_none()
            && io::stdout().is_terminal()
            && std::env::var_os("NO_COLOR").is_none();
        let text = match self.format {
            Format::Text => render::text(report, color),
            Format::Json => render::json(report),
            Format::Sarif => render::sarif(report),
        };
        match &self.output {
            Some(path) => {
                std::fs::write(path, text).map_err(|e| format!("{}: {e}", path.display()))?
            }
            None => print(&text)?,
        }
        if !report.problems.is_empty() {
            return Ok(ExitCode::from(2));
        }
        let limit = match self.fail_on {
            Some(Limit::Error) => FailOn::Error,
            Some(Limit::Warning) => FailOn::Warning,
            Some(Limit::Never) => FailOn::Never,
            None => config.fail_on,
        };
        let fails = match limit {
            FailOn::Error => report.worst() >= Some(Severity::Error),
            FailOn::Warning => report.worst() >= Some(Severity::Warning),
            FailOn::Never => false,
        };
        Ok(ExitCode::from(u8::from(fails)))
    }
}
