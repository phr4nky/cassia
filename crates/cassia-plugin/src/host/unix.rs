//! Worker processes on macOS and Linux.
//!
//! The three standard streams of the worker are its pipes and the shared
//! memory, so no other file is open in it.

use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use memmap2::{MmapMut, MmapOptions};

use super::{INPUT, Limits, OUTPUT, WORKER};

pub type Memory = MmapMut;

pub struct Process {
    child: Arc<Mutex<Child>>,
    input: ChildStdin,
    /// Set when it was killed because of its memory.
    greedy: Arc<AtomicBool>,
}

impl Process {
    pub fn start(
        program: &Path,
        library: &Path,
        limits: Limits,
    ) -> Result<(Self, Memory, ChildStdout), String> {
        let text = |e: io::Error| e.to_string();
        let shared = shared_memory(INPUT + OUTPUT).map_err(text)?;
        // SAFETY: the memory is shared with the worker on purpose. It cannot
        // be made smaller; see `shared_memory`.
        let memory =
            unsafe { MmapOptions::new().len(INPUT + OUTPUT).map_mut(&shared) }.map_err(text)?;
        let mut child = Command::new(program)
            .arg(WORKER)
            .arg(library)
            .arg(limits.memory.to_string())
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::from(shared))
            .spawn()
            .map_err(text)?;
        let input = child.stdin.take().expect("was requested");
        let output = child.stdout.take().expect("was requested");
        let child = Arc::new(Mutex::new(child));
        let greedy = Arc::new(AtomicBool::new(false));
        watch(&child, &greedy, limits.memory);
        Ok((
            Self {
                child,
                input,
                greedy,
            },
            memory,
            output,
        ))
    }

    pub fn input(&mut self) -> &mut ChildStdin {
        &mut self.input
    }

    pub fn kill(&mut self) {
        let mut child = self.child.lock().unwrap_or_else(|e| e.into_inner());
        let _ = child.kill();
        let _ = child.wait();
    }

    /// Why the worker is gone.
    pub fn ending(&mut self) -> String {
        let mut child = self.child.lock().unwrap_or_else(|e| e.into_inner());
        let _ = child.kill();
        let status = child.wait();
        if self.greedy.load(Ordering::Relaxed) {
            return "it used too much memory".into();
        }
        match status.map(|s| (s.signal(), s.code())) {
            Ok((Some(signal), _)) => format!("it crashed with signal {signal}"),
            Ok((_, Some(code))) => format!("it ended with code {code}"),
            _ => "it ended".into(),
        }
    }
}

/// Memory without a name that keeps its size.
#[cfg(target_os = "linux")]
fn shared_memory(size: usize) -> io::Result<File> {
    // SAFETY: plain system calls with valid arguments; the new descriptor
    // belongs to nobody else.
    unsafe {
        let fd = libc::memfd_create(
            c"cassia".as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
        );
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let file = File::from(OwnedFd::from_raw_fd(fd));
        file.set_len(size as u64)?;
        // Otherwise a smaller file would crash whoever reads the mapping.
        let seals = libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;
        if libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, seals) < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(file)
    }
}

/// Memory without a name. The system lets its size be set only once.
#[cfg(not(target_os = "linux"))]
fn shared_memory(size: usize) -> io::Result<File> {
    use std::sync::atomic::AtomicU32;
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let name = format!(
        "/cassia-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    );
    let name = std::ffi::CString::new(name).expect("no zero byte");
    // SAFETY: plain system calls with valid arguments; the new descriptor
    // belongs to nobody else.
    unsafe {
        let mode: libc::c_uint = 0o600;
        let fd = libc::shm_open(
            name.as_ptr(),
            libc::O_RDWR | libc::O_CREAT | libc::O_EXCL,
            mode,
        );
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let file = File::from(OwnedFd::from_raw_fd(fd));
        libc::shm_unlink(name.as_ptr());
        if libc::ftruncate(file.as_raw_fd(), size as libc::off_t) < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(file)
    }
}

/// macOS does not enforce limits for memory, so another thread looks.
#[cfg(target_os = "macos")]
fn watch(child: &Arc<Mutex<Child>>, greedy: &Arc<AtomicBool>, limit: u64) {
    use std::time::Duration;
    let (child, greedy) = (Arc::downgrade(child), greedy.clone());
    std::thread::spawn(move || {
        while let Some(child) = child.upgrade() {
            {
                let mut child = child.lock().unwrap_or_else(|e| e.into_inner());
                if !matches!(child.try_wait(), Ok(None)) {
                    return;
                }
                if footprint(child.id()).is_some_and(|used| used > limit) {
                    greedy.store(true, Ordering::Relaxed);
                    let _ = child.kill();
                    return;
                }
            }
            drop(child);
            std::thread::sleep(Duration::from_millis(5));
        }
    });
}

/// Memory that a process uses.
#[cfg(target_os = "macos")]
fn footprint(pid: u32) -> Option<u64> {
    // SAFETY: the structure has the size that this version asks for.
    unsafe {
        let mut info: libc::rusage_info_v2 = std::mem::zeroed();
        let result =
            libc::proc_pid_rusage(pid as i32, libc::RUSAGE_INFO_V2, (&raw mut info).cast());
        (result == 0).then_some(info.ri_phys_footprint)
    }
}

/// The worker limits itself with `setrlimit` before it loads the library.
#[cfg(not(target_os = "macos"))]
fn watch(_: &Arc<Mutex<Child>>, _: &Arc<AtomicBool>, _: u64) {}
