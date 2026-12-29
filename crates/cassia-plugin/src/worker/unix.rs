use std::fs::File;
use std::io;
use std::os::fd::{FromRawFd, OwnedFd};

use memmap2::{MmapMut, MmapOptions};

use crate::host::{INPUT, OUTPUT};

/// The connection to Cassia.
pub struct Channel {
    pub input: File,
    pub output: File,
    pub memory: MmapMut,
}

impl Channel {
    /// Takes the channel out of the standard streams and closes everything
    /// else.
    ///
    /// # Safety
    ///
    /// Nobody else may use any file descriptor of this process.
    pub unsafe fn open(_: u64) -> io::Result<Self> {
        // SAFETY: see above.
        unsafe {
            let memory = File::from(OwnedFd::from_raw_fd(libc::dup(2)));
            let map = MmapOptions::new().len(INPUT + OUTPUT).map_mut(&memory)?;
            drop(memory);
            let (input, output) = (libc::dup(0), libc::dup(1));
            // What a plugin prints must not get into the channel.
            let null = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR);
            if input < 0 || output < 0 || null < 0 {
                return Err(io::Error::last_os_error());
            }
            for fd in 0..3 {
                libc::dup2(null, fd);
            }
            for fd in (3..1024).filter(|fd| *fd != input && *fd != output) {
                libc::close(fd);
            }
            let (input, output) = (OwnedFd::from_raw_fd(input), OwnedFd::from_raw_fd(output));
            Ok(Self {
                input: input.into(),
                output: output.into(),
                memory: map,
            })
        }
    }
}

/// Sets limits that hold for the rest of the process.
pub fn limit(memory: u64) -> io::Result<()> {
    let mut limits = vec![
        (libc::RLIMIT_CORE, 0),
        (libc::RLIMIT_FSIZE, 0),
        (libc::RLIMIT_NOFILE, 64),
    ];
    if cfg!(target_os = "linux") {
        // This counts address space, which the shared memory, libraries and
        // stacks of the process also use.
        limits.push((
            libc::RLIMIT_AS,
            memory + (INPUT + OUTPUT) as u64 + (256 << 20),
        ));
    }
    for (what, most) in limits {
        let limit = libc::rlimit {
            rlim_cur: most as libc::rlim_t,
            rlim_max: most as libc::rlim_t,
        };
        // SAFETY: the structure is valid.
        if unsafe { libc::setrlimit(what, &limit) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}
