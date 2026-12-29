//! Starts plugins in their own processes and gives them work.

#[cfg(unix)]
mod unix;
#[cfg(windows)]
pub(crate) mod windows;

use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use std::sync::Mutex;
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::time::Duration;

use cassia_core::rule::{BatchChecker, BatchResult};
use cassia_core::{Body, Exchange, RuleMeta, redact};
use rayon::prelude::*;
use sha2::{Digest, Sha256};

#[cfg(unix)]
use unix::{Memory, Process};
#[cfg(windows)]
use windows::{Memory, Process};

use crate::wire;

/// First argument of a worker process.
pub(crate) const WORKER: &str = "__cassia-plugin-worker";
/// Memory for batches, shared with the worker.
pub(crate) const INPUT: usize = 32 << 20;
/// Memory for findings, shared with the worker.
pub(crate) const OUTPUT: usize = 8 << 20;
/// Exchanges per round trip.
const BATCH: usize = 512;
/// Loading must finish in this time, whatever the limit for a batch is.
const START: Duration = Duration::from_secs(10);

/// What a plugin may use.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Time for one batch.
    pub time: Duration,
    /// Memory in bytes, on top of what the process itself needs.
    pub memory: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            time: Duration::from_secs(10),
            memory: 256 << 20,
        }
    }
}

/// A running plugin.
pub struct Plugin {
    name: String,
    metas: Vec<RuleMeta>,
    limits: Limits,
    /// The worker, or why it is gone.
    worker: Mutex<Result<Worker, String>>,
}

struct Worker {
    process: Process,
    replies: Receiver<(u8, usize)>,
    memory: Memory,
    /// The library's private copy; removed with the worker.
    _folder: tempfile::TempDir,
}

/// The SHA-256 of a file's content in hexadecimal.
pub fn sha256(content: &[u8]) -> String {
    Sha256::digest(content)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

impl Plugin {
    /// Starts a plugin.
    ///
    /// `sha256` is the expected hash of the library. `program` is an
    /// executable that calls [`run_if_worker`](crate::run_if_worker) first
    /// thing in `main`; usually it is the running one.
    pub fn start(
        library: &Path,
        sha256: &str,
        limits: Limits,
        program: &Path,
    ) -> Result<Self, String> {
        let name = library
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        let fail = |e: String| format!("the plugin {name} was not started: {e}");
        let content = fs::read(library).map_err(|e| fail(e.to_string()))?;
        let actual = self::sha256(&content);
        if !actual.eq_ignore_ascii_case(sha256.trim()) {
            return Err(fail(format!(
                "its SHA-256 is {actual}, but {sha256} was expected"
            )));
        }
        // The checked bytes are what will be loaded, even if the file changes.
        let folder = tempfile::Builder::new()
            .prefix("cassia-plugin-")
            .tempdir()
            .map_err(|e| fail(e.to_string()))?;
        let real = folder
            .path()
            .canonicalize()
            .map_err(|e| fail(e.to_string()))?;
        let copy =
            real.join(Path::new("plugin").with_extension(library.extension().unwrap_or_default()));
        fs::write(&copy, content).map_err(|e| fail(e.to_string()))?;
        let worker = Worker::start(&copy, folder, limits, program).map_err(&fail)?;
        let (mut worker, described) = worker;
        let metas: Vec<RuleMeta> = serde_json::from_slice(&described).map_err(|e| {
            worker.process.kill();
            fail(format!("the descriptions of its rules are not valid: {e}"))
        })?;
        for meta in &metas {
            let trigger = meta
                .trigger
                .as_ref()
                .is_some_and(|(_, n)| http::HeaderName::try_from(n.as_str()).is_err());
            let fine = meta.id.len() <= 200
                && meta.id.contains('/')
                && !meta.id.chars().any(char::is_control);
            if trigger || !fine {
                worker.process.kill();
                return Err(fail(format!(
                    "the rule `{}` is not valid",
                    meta.id.escape_debug()
                )));
            }
        }
        Ok(Self {
            name,
            metas,
            limits,
            worker: Mutex::new(Ok(worker)),
        })
    }

    fn round(
        &self,
        worker: &mut Worker,
        batch: &[Exchange],
        active: &[u32],
    ) -> Result<BatchResult, String> {
        let bytes = wire::encode_batch(active, batch);
        if bytes.len() > INPUT {
            return match batch {
                [one] => {
                    let mut small = one.clone();
                    for m in [&mut small.request, &mut small.response] {
                        if let Body::Some { bytes, .. } = &mut m.body {
                            *bytes = None;
                        }
                    }
                    let bytes = wire::encode_batch(active, std::slice::from_ref(&small));
                    if bytes.len() > INPUT {
                        return Ok(BatchResult {
                            applied: vec![0; active.len()],
                            findings: Vec::new(),
                        });
                    }
                    self.ask(worker, &bytes, active.len())
                }
                _ => {
                    let (a, b) = batch.split_at(batch.len() / 2);
                    let mut result = self.round(worker, a, active)?;
                    append(&mut result, self.round(worker, b, active)?, a.len());
                    Ok(result)
                }
            };
        }
        self.ask(worker, &bytes, active.len())
    }

    fn ask(&self, worker: &mut Worker, bytes: &[u8], active: usize) -> Result<BatchResult, String> {
        worker.memory[..bytes.len()].copy_from_slice(bytes);
        worker
            .process
            .input()
            .write_all(&(bytes.len() as u64).to_le_bytes())
            .map_err(|_| worker.process.ending())?;
        let out = worker.wait(self.limits.time)?;
        let result = wire::decode_result(&out).filter(|r| r.applied.len() == active);
        result.ok_or_else(|| "its answer is not valid".to_string())
    }
}

/// Adds the result of exchanges that start at `offset`.
fn append(all: &mut BatchResult, more: BatchResult, offset: usize) {
    for (sum, n) in all.applied.iter_mut().zip(more.applied) {
        *sum = sum.saturating_add(n);
    }
    all.findings.extend(more.findings.into_iter().map(|mut f| {
        f.exchange = f.exchange.saturating_add(offset as u32);
        f
    }));
}

impl Worker {
    fn start(
        library: &Path,
        folder: tempfile::TempDir,
        limits: Limits,
        program: &Path,
    ) -> Result<(Self, Vec<u8>), String> {
        let (process, memory, output) = Process::start(program, library, limits)?;
        let (send, replies) = channel();
        std::thread::spawn(move || {
            let mut output = output;
            let mut reply = [0; 9];
            while output.read_exact(&mut reply).is_ok() {
                let length = u64::from_le_bytes(reply[1..].try_into().expect("eight bytes"));
                if send
                    .send((reply[0], usize::try_from(length).unwrap_or(usize::MAX)))
                    .is_err()
                {
                    break;
                }
            }
        });
        let mut worker = Self {
            process,
            replies,
            memory,
            _folder: folder,
        };
        match worker.wait(START) {
            Ok(described) => Ok((worker, described)),
            Err(e) => {
                worker.process.kill();
                Err(e)
            }
        }
    }

    /// Waits for an answer and copies it, so it cannot change any more.
    fn wait(&mut self, time: Duration) -> Result<Vec<u8>, String> {
        let (code, length) = match self.replies.recv_timeout(time) {
            Ok(reply) => reply,
            Err(RecvTimeoutError::Timeout) => {
                self.process.kill();
                return Err(format!(
                    "it took longer than {} seconds",
                    time.as_secs_f32()
                ));
            }
            Err(RecvTimeoutError::Disconnected) => return Err(self.process.ending()),
        };
        if length > OUTPUT {
            return Err("its answer is too large".into());
        }
        // SAFETY: the range is within the mapping. The worker can write to it
        // at any time, so it is only read through a raw pointer here.
        let mut out = vec![0; length];
        unsafe {
            std::ptr::copy_nonoverlapping(self.memory.as_ptr().add(INPUT), out.as_mut_ptr(), length)
        };
        if code != 0 {
            let text: String = String::from_utf8_lossy(&out)
                .chars()
                .filter(|c| !c.is_control())
                .take(500)
                .collect();
            return Err(text);
        }
        Ok(out)
    }
}

impl BatchChecker for Plugin {
    fn metas(&self) -> &[RuleMeta] {
        &self.metas
    }

    fn check(&self, batch: &[Exchange], active: &[u32]) -> Result<BatchResult, String> {
        let clean: Vec<Exchange> = batch
            .par_iter()
            .map(|x| {
                let mut x = x.clone();
                redact::exchange(&mut x);
                x
            })
            .collect();
        let mut state = self.worker.lock().unwrap_or_else(|e| e.into_inner());
        let mut all = BatchResult {
            applied: vec![0; active.len()],
            findings: Vec::new(),
        };
        for (n, part) in clean.chunks(BATCH).enumerate() {
            let worker = state.as_mut().map_err(|e| e.clone())?;
            match self.round(worker, part, active) {
                Ok(more) => append(&mut all, more, n * BATCH),
                Err(e) => {
                    let e = format!(
                        "the plugin {} was stopped, so its rules are not complete: {e}",
                        self.name
                    );
                    worker.process.kill();
                    *state = Err(e.clone());
                    return Err(e);
                }
            }
        }
        Ok(all)
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.process.kill();
    }
}
