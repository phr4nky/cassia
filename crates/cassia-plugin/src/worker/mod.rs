//! The process that runs one plugin.

#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod lock;
#[cfg(target_os = "macos")]
#[path = "macos.rs"]
mod lock;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

use std::ffi::c_void;
use std::io::{Read, Write};
use std::path::Path;

#[cfg(unix)]
use unix::Channel;
#[cfg(windows)]
use windows::Channel;

use crate::abi::{ABI, ENTRY, Entry, PluginV1};
use crate::host::{INPUT, OUTPUT, WORKER};

/// Becomes a plugin worker if this process was started as one; it does not
/// return then. Call it first thing in `main`.
pub fn run_if_worker() {
    let mut args = std::env::args_os().skip(1);
    if args.next().is_none_or(|a| a != WORKER) {
        return;
    }
    let library = args.next();
    let memory = args.next().and_then(|m| m.to_str()?.parse().ok());
    let (Some(library), Some(memory)) = (library, memory) else {
        std::process::exit(2);
    };
    // SAFETY: this process was started with the channel in its standard
    // streams and has no other threads.
    let Ok(mut channel) = (unsafe { Channel::open(memory) }) else {
        std::process::exit(3);
    };
    // SAFETY: no other thread can use the environment.
    std::env::vars_os().for_each(|(name, _)| unsafe { std::env::remove_var(name) });
    // Nothing of the library may run before this succeeded.
    let result = lock(Path::new(&library), memory).and_then(|()| load(Path::new(&library)));
    let plugin = match result {
        Ok(plugin) => plugin,
        Err(e) => {
            channel.answer(1, e.as_bytes());
            std::process::exit(4);
        }
    };
    serve(&mut channel, plugin);
    std::process::exit(0);
}

#[cfg(unix)]
fn lock(library: &Path, memory: u64) -> Result<(), String> {
    unix::limit(memory).map_err(|e| format!("its limits could not be set: {e}"))?;
    lock::down(library).map_err(|e| format!("the sandbox could not be set up: {e}"))
}

/// Windows starts the process inside of its sandbox; this checks that.
#[cfg(windows)]
fn lock(_: &Path, _: u64) -> Result<(), String> {
    windows::check_sandbox()
}

fn load(library: &Path) -> Result<&'static PluginV1, String> {
    // SAFETY: the library is not trusted. That is why this process has no
    // rights any more.
    unsafe {
        let library = libloading::Library::new(library)
            .map_err(|e| format!("it could not be loaded: {e}"))?;
        let library = Box::leak(Box::new(library));
        let entry: libloading::Symbol<'_, Entry> = library
            .get(ENTRY.as_bytes())
            .map_err(|_| "it is not a Cassia plugin")?;
        let plugin = entry();
        if plugin.is_null()
            || (*plugin).abi != ABI
            || ((*plugin).size as usize) < size_of::<PluginV1>()
        {
            return Err(format!("it does not use version {ABI} of the interface"));
        }
        Ok(&*plugin)
    }
}

unsafe extern "C" fn write(context: *mut c_void, data: *const u8, length: usize) {
    // SAFETY: `context` is the vector from `serve`.
    unsafe {
        let out = &mut *context.cast::<Vec<u8>>();
        if length > 0 && !data.is_null() && out.len().saturating_add(length) <= OUTPUT + 1 {
            out.extend_from_slice(std::slice::from_raw_parts(data, length));
        } else if length > 0 {
            // One byte too many tells that something is missing.
            out.resize(OUTPUT + 1, 0);
        }
    }
}

fn serve(channel: &mut Channel, plugin: &PluginV1) {
    let mut out: Vec<u8> = Vec::new();
    // SAFETY: the plugin follows the interface or harms only this process.
    let code = unsafe { (plugin.describe)((&raw mut out).cast(), write) };
    channel.reply(code, &out);
    let mut length = [0; 8];
    while channel.input.read_exact(&mut length).is_ok() {
        let length = u64::from_le_bytes(length) as usize;
        if length > INPUT {
            return;
        }
        out.clear();
        let batch = channel.memory.as_ptr();
        let code = unsafe { (plugin.check)(batch, length, (&raw mut out).cast(), write) };
        channel.reply(code, &out);
    }
}

impl Channel {
    fn reply(&mut self, code: i32, out: &[u8]) {
        if out.len() > OUTPUT {
            self.answer(1, b"its answer is too large");
        } else {
            self.answer((code != 0).into(), out);
        }
    }

    fn answer(&mut self, code: u8, out: &[u8]) {
        let length = out.len().min(OUTPUT);
        self.memory[INPUT..INPUT + length].copy_from_slice(&out[..length]);
        let mut reply = [code; 9];
        reply[1..].copy_from_slice(&(length as u64).to_le_bytes());
        if self
            .output
            .write_all(&reply)
            .and_then(|()| self.output.flush())
            .is_err()
        {
            std::process::exit(5);
        }
    }
}
