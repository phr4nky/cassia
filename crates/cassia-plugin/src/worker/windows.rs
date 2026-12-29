use std::fs::File;
use std::io;
use std::os::windows::io::FromRawHandle;
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::Security::{
    GetTokenInformation, TOKEN_GROUPS, TOKEN_QUERY, TokenCapabilities, TokenIsAppContainer,
};
use windows_sys::Win32::System::Console::{
    GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, SetStdHandle,
};
use windows_sys::Win32::System::JobObjects::IsProcessInJob;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::host::windows::Shared;

/// The connection to Cassia.
pub struct Channel {
    pub input: File,
    pub output: File,
    pub memory: Shared,
}

impl Channel {
    /// Takes the channel out of the standard streams.
    ///
    /// # Safety
    ///
    /// Nobody else may use the standard streams.
    pub unsafe fn open(_: u64) -> io::Result<Self> {
        // SAFETY: see above.
        unsafe {
            let (input, output) = (
                GetStdHandle(STD_INPUT_HANDLE),
                GetStdHandle(STD_OUTPUT_HANDLE),
            );
            let section = GetStdHandle(STD_ERROR_HANDLE);
            let memory = Shared::map(section)?;
            CloseHandle(section);
            // What a plugin prints must not get into the channel.
            for stream in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
                SetStdHandle(stream, null_mut());
            }
            Ok(Self {
                input: File::from_raw_handle(input),
                output: File::from_raw_handle(output),
                memory,
            })
        }
    }
}

/// Makes sure that this process is in a container without capabilities and
/// in a job.
pub fn check_sandbox() -> Result<(), String> {
    let failed = |what: &str| format!("{what}: {}", io::Error::last_os_error());
    // SAFETY: all buffers are large enough and aligned.
    unsafe {
        let mut token: HANDLE = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(failed("the sandbox could not be checked"));
        }
        let (mut contained, mut size) = (0u32, 0);
        let known = GetTokenInformation(
            token,
            TokenIsAppContainer,
            (&raw mut contained).cast(),
            4,
            &mut size,
        );
        // Without capabilities this is only a count.
        let mut groups = [0usize; 64];
        let space = size_of_val(&groups) as u32;
        let listed = GetTokenInformation(
            token,
            TokenCapabilities,
            groups.as_mut_ptr().cast(),
            space,
            &mut size,
        );
        let count = (*groups.as_ptr().cast::<TOKEN_GROUPS>()).GroupCount;
        CloseHandle(token);
        let mut limited = 0;
        let asked = IsProcessInJob(GetCurrentProcess(), null_mut(), &mut limited);
        if known == 0 || listed == 0 || asked == 0 || contained == 0 || count != 0 || limited == 0 {
            return Err("this process is not in its sandbox".into());
        }
    }
    Ok(())
}
