//! Writes the generated input to files:
//!
//! ```text
//! cargo run --release -p cassia-benches -- spec 1000 > spec.json
//! cargo run --release -p cassia-benches -- har 1000000000 > traffic.har
//! ```

use std::io::{BufWriter, Write};

fn main() -> std::io::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut out = BufWriter::with_capacity(1 << 20, std::io::stdout().lock());
    match (
        args.first().map(String::as_str),
        args.get(1).and_then(|n| n.parse().ok()),
    ) {
        (Some("spec"), Some(n)) => {
            serde_json::to_writer_pretty(&mut out, &cassia_benches::description(n as usize))?
        }
        (Some("har"), Some(n)) => {
            cassia_benches::recording(&mut out, n)?;
        }
        _ => {
            eprintln!("usage: cassia-benches spec <operations> | har <bytes>");
            std::process::exit(2);
        }
    }
    out.flush()
}
