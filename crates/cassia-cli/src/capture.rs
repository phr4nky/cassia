//! `cassia capture`.

use std::fs::OpenOptions;
use std::io::BufWriter;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::mpsc::{Receiver, channel};

use cassia_capture::Target;
use cassia_core::config::Config;
use cassia_core::model::ApiModel;
use cassia_core::{Exchange, Mode, Runner, Tally};
use clap::Args;

use crate::{Output, load, rules, runtime};

/// Exchanges that are judged together if many arrive at once.
const BATCH: usize = 256;

#[derive(Args)]
pub struct Arguments {
    /// Base URL of the API that requests are forwarded to.
    #[arg(long, value_name = "URL")]
    target: Option<String>,
    /// Port on this computer; 0 takes a free one.
    #[arg(long, default_value_t = 8080)]
    port: u16,
    /// Write the traffic to this HAR file. It must not exist yet.
    #[arg(long, value_name = "FILE", required_unless_present = "analyze")]
    har: Option<PathBuf>,
    /// Check the traffic and print a report at the end.
    #[arg(long)]
    analyze: bool,
    /// Also check the traffic against this description.
    #[arg(long, value_name = "FILE", requires = "analyze")]
    spec: Option<PathBuf>,
    #[command(flatten)]
    output: Output,
}

pub fn run(arguments: Arguments, config: &Config) -> Result<ExitCode, String> {
    let url = arguments
        .target
        .or(config.target.clone())
        .ok_or("which API? Use --target or set `target` in cassia.toml")?;
    let target = Target::new(&url)?;
    let (model, notes) = match arguments
        .spec
        .or(config.spec.clone())
        .filter(|_| arguments.analyze)
    {
        Some(spec) => load(&spec).map(|(m, n)| (Some(m), n))?,
        None => (None, Vec::new()),
    };
    let set = if arguments.analyze {
        rules::to_run(config, model.as_ref())?
    } else {
        Default::default()
    };
    let runner = Runner::new(&set, Mode::Analyze, config);
    let writer = match &arguments.har {
        Some(path) => {
            let file = OpenOptions::new().write(true).create_new(true).open(path);
            let file = file.map_err(|e| format!("{}: {e}", path.display()))?;
            Some(cassia_har::Writer::new(BufWriter::new(file)).map_err(|e| e.to_string())?)
        }
        None => None,
    };

    let (send, receive) = channel();
    let (tally, seen) = std::thread::scope(|scope| {
        let work = scope.spawn(|| record(receive, writer, model.as_deref(), &runner));
        let served = runtime().and_then(|r| {
            r.block_on(async {
                let listener = tokio::net::TcpListener::bind(("127.0.0.1", arguments.port)).await;
                let listener = listener.map_err(|e| format!("port {}: {e}", arguments.port))?;
                let address = listener.local_addr().map_err(|e| e.to_string())?;
                eprintln!("Send requests to http://{address}; Ctrl-C ends the recording.");
                let recorder = move |x| {
                    let _ = send.send(x);
                };
                let stop = async {
                    let _ = tokio::signal::ctrl_c().await;
                };
                cassia_capture::run(listener, target, recorder, stop).await
            })
        });
        let recorded = work.join().map_err(|_| "the recorder failed".to_string())?;
        served.and(recorded)
    })?;
    eprintln!("{seen} requests recorded.");
    if !arguments.analyze {
        return Ok(ExitCode::SUCCESS);
    }
    let mut report = runner.finish(tally, &cassia_core::redact::target(&url));
    report.notes.extend(notes);
    arguments.output.finish(&report, config)
}

/// Writes and judges exchanges until the proxy stops.
fn record<W: std::io::Write + std::io::Seek>(
    receive: Receiver<Exchange>,
    mut writer: Option<cassia_har::Writer<W>>,
    model: Option<&ApiModel>,
    runner: &Runner,
) -> Result<(Tally, u64), String> {
    let mut tally = Tally::default();
    let mut seen = 0;
    while let Ok(first) = receive.recv() {
        let mut batch = vec![first];
        batch.extend(receive.try_iter().take(BATCH - 1));
        for x in &mut batch {
            x.position = Some(seen);
            seen += 1;
            if let Some(writer) = &mut writer {
                writer
                    .write(x)
                    .map_err(|e| format!("the recording could not be written: {e}"))?;
            }
            eprintln!("{}", x.place());
            if let Some(model) = model {
                model.assign(x);
            }
        }
        tally = tally.merge(runner.check_all(&batch));
    }
    Ok((tally, seen))
}
