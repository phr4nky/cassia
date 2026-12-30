//! Worker processes on Windows, inside of an AppContainer and a job.
//!
//! The container has no capabilities, so it has no network and no access to
//! the files of the user. The job limits memory and allows one process.

use std::ffi::c_void;
use std::fs::File;
use std::io;
use std::ops::{Deref, DerefMut};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU32, Ordering};

use windows_sys::Win32::Foundation::{
    HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, LocalFree, SetHandleInformation,
};
use windows_sys::Win32::Security::Authorization::{
    EXPLICIT_ACCESS_W, GRANT_ACCESS, GetNamedSecurityInfoW, SE_FILE_OBJECT, SetEntriesInAclW,
    SetNamedSecurityInfoW, TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN,
};
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeleteAppContainerProfile,
};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, FreeSid, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
    SECURITY_CAPABILITIES, SUB_CONTAINERS_AND_OBJECTS_INHERIT,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_EXECUTE, FILE_GENERIC_READ};
use windows_sys::Win32::System::JobObjects::{
    CreateJobObjectW, JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_PROCESS_MEMORY,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject,
};
use windows_sys::Win32::System::Memory::{
    CreateFileMappingW, FILE_MAP_READ, FILE_MAP_WRITE, MEMORY_MAPPED_VIEW_ADDRESS, MapViewOfFile,
    PAGE_READWRITE, UnmapViewOfFile,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, CreateProcessW, DeleteProcThreadAttributeList,
    EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess, INFINITE, InitializeProcThreadAttributeList,
    PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
    PROC_THREAD_ATTRIBUTE_JOB_LIST, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
    PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOEXW, UpdateProcThreadAttribute,
    WaitForSingleObject,
};

use super::{INPUT, Limits, OUTPUT, WORKER};

/// What the process itself needs, besides the shared memory.
const OWN_MEMORY: u64 = 64 << 20;

pub type Memory = Shared;

/// Memory that two processes use.
pub struct Shared(*mut u8);

// SAFETY: it is plain memory that belongs to this value.
unsafe impl Send for Shared {}

impl Shared {
    /// Maps the memory that a handle stands for.
    pub fn map(handle: HANDLE) -> io::Result<Self> {
        // SAFETY: a wrong handle makes the call fail.
        let view =
            unsafe { MapViewOfFile(handle, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, INPUT + OUTPUT) };
        if view.Value.is_null() {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self(view.Value.cast()))
        }
    }
}

impl Deref for Shared {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        // SAFETY: the mapping has this size.
        unsafe { std::slice::from_raw_parts(self.0, INPUT + OUTPUT) }
    }
}

impl DerefMut for Shared {
    fn deref_mut(&mut self) -> &mut [u8] {
        // SAFETY: the mapping has this size.
        unsafe { std::slice::from_raw_parts_mut(self.0, INPUT + OUTPUT) }
    }
}

impl Drop for Shared {
    fn drop(&mut self) {
        // SAFETY: it was mapped by `map` and nobody uses it any more.
        unsafe {
            UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS {
                Value: self.0.cast(),
            })
        };
    }
}

pub struct Process {
    input: File,
    process: OwnedHandle,
    job: OwnedHandle,
    _container: Container,
}

impl Process {
    pub fn start(
        program: &Path,
        library: &Path,
        limits: Limits,
    ) -> Result<(Self, Memory, File), String> {
        let library = plain(library);
        let folder = library.parent().ok_or("the library has no folder")?;
        let container =
            Container::new().map_err(|e| format!("no AppContainer could be made: {e}"))?;
        // The container cannot read the folder that Cassia is installed in.
        let copy = folder.join("worker.exe");
        std::fs::copy(program, &copy).map_err(|e| e.to_string())?;
        container
            .may_read(folder)
            .map_err(|e| format!("the access to the plugin could not be set: {e}"))?;
        // SAFETY: see the function.
        unsafe { spawn(container, &copy, &library, limits) }
            .map_err(|e| format!("the sandbox could not be started: {e}"))
    }

    pub fn input(&mut self) -> &mut File {
        &mut self.input
    }

    pub fn kill(&mut self) {
        // SAFETY: both handles are open as long as this value exists.
        unsafe {
            TerminateJobObject(self.job.as_raw_handle(), 1);
            // Its files can only be removed after it ended.
            WaitForSingleObject(self.process.as_raw_handle(), INFINITE);
        }
    }

    /// Why the worker is gone.
    pub fn ending(&mut self) -> String {
        let mut code = 0;
        // SAFETY: the handle is open and `code` can be written to.
        unsafe {
            // It closed its channel, so it is about to end.
            WaitForSingleObject(self.process.as_raw_handle(), 2000);
            GetExitCodeProcess(self.process.as_raw_handle(), &mut code);
        }
        self.kill();
        format!("it ended with code {code:#x}, for example because of a crash or too much memory")
    }
}

/// A container that is removed with its private folder.
struct Container {
    name: Vec<u16>,
    sid: PSID,
}

// SAFETY: the identifier is memory that belongs to this value.
unsafe impl Send for Container {}

impl Container {
    fn new() -> io::Result<Self> {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let name = format!(
            "cassia-plugin-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let name = wide(name.as_ref());
        let title = wide("Cassia plugin".as_ref());
        let mut sid = null_mut();
        // SAFETY: the names end with zero. Left-overs of a crashed run with
        // the same process number are removed first.
        let result = unsafe {
            DeleteAppContainerProfile(name.as_ptr());
            CreateAppContainerProfile(
                name.as_ptr(),
                title.as_ptr(),
                title.as_ptr(),
                null(),
                0,
                &mut sid,
            )
        };
        if result < 0 {
            Err(io::Error::from_raw_os_error(result))
        } else {
            Ok(Self { name, sid })
        }
    }

    /// Lets the container read a folder and run what is in it.
    fn may_read(&self, folder: &Path) -> io::Result<()> {
        let check = |code: u32| {
            if code == 0 {
                Ok(())
            } else {
                Err(io::Error::from_raw_os_error(code as i32))
            }
        };
        let path = wide(folder.as_os_str());
        // SAFETY: all pointers are valid during the calls, and what the
        // system allocated is freed once.
        unsafe {
            let mut old: *mut ACL = null_mut();
            let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
            let what = DACL_SECURITY_INFORMATION;
            check(GetNamedSecurityInfoW(
                path.as_ptr(),
                SE_FILE_OBJECT,
                what,
                null_mut(),
                null_mut(),
                &mut old,
                null_mut(),
                &mut descriptor,
            ))?;
            let mut access: EXPLICIT_ACCESS_W = std::mem::zeroed();
            access.grfAccessPermissions = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
            access.grfAccessMode = GRANT_ACCESS;
            access.grfInheritance = SUB_CONTAINERS_AND_OBJECTS_INHERIT;
            access.Trustee.TrusteeForm = TRUSTEE_IS_SID;
            access.Trustee.TrusteeType = TRUSTEE_IS_UNKNOWN;
            access.Trustee.ptstrName = self.sid.cast();
            let mut new: *mut ACL = null_mut();
            let result = check(SetEntriesInAclW(1, &access, old, &mut new)).and_then(|()| {
                check(SetNamedSecurityInfoW(
                    path.as_ptr(),
                    SE_FILE_OBJECT,
                    what,
                    null_mut(),
                    null_mut(),
                    new,
                    null(),
                ))
            });
            LocalFree(new.cast());
            LocalFree(descriptor.cast());
            result
        }
    }
}

impl Drop for Container {
    fn drop(&mut self) {
        // SAFETY: the name ends with zero and the identifier is freed once.
        unsafe {
            DeleteAppContainerProfile(self.name.as_ptr());
            FreeSid(self.sid);
        }
    }
}

fn check(result: i32) -> io::Result<()> {
    if result == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

unsafe fn owned(handle: HANDLE) -> io::Result<OwnedHandle> {
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the caller got the handle from the system just now.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

/// Starts the worker. It is in the container and in the job from its first
/// instruction on and gets three handles: two pipes and the shared memory.
unsafe fn spawn(
    container: Container,
    program: &Path,
    library: &Path,
    limits: Limits,
) -> io::Result<(Process, Memory, File)> {
    // SAFETY: every structure is initialized and outlives the calls that use
    // it; every handle has one owner.
    unsafe {
        let job = owned(CreateJobObjectW(null(), null()))?;
        let mut most: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        most.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_ACTIVE_PROCESS
            | JOB_OBJECT_LIMIT_PROCESS_MEMORY
            | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
        most.BasicLimitInformation.ActiveProcessLimit = 1;
        most.ProcessMemoryLimit =
            usize::try_from(limits.memory.saturating_add(OWN_MEMORY)).unwrap_or(usize::MAX);
        let size = size_of_val(&most) as u32;
        check(SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            (&raw const most).cast(),
            size,
        ))?;

        let inherit = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: null_mut(),
            bInheritHandle: 1,
        };
        let pipe = || -> io::Result<(OwnedHandle, OwnedHandle)> {
            let (mut read, mut write) = (null_mut(), null_mut());
            check(CreatePipe(&mut read, &mut write, &inherit, 0))?;
            Ok((owned(read)?, owned(write)?))
        };
        let (their_input, input) = pipe()?;
        let (output, their_output) = pipe()?;
        for ours in [&input, &output] {
            check(SetHandleInformation(
                ours.as_raw_handle(),
                HANDLE_FLAG_INHERIT,
                0,
            ))?;
        }
        let size = (INPUT + OUTPUT) as u32;
        let section = owned(CreateFileMappingW(
            INVALID_HANDLE_VALUE,
            &inherit,
            PAGE_READWRITE,
            0,
            size,
            null(),
        ))?;
        let memory = Shared::map(section.as_raw_handle())?;

        let handles = [
            their_input.as_raw_handle(),
            their_output.as_raw_handle(),
            section.as_raw_handle(),
        ];
        let jobs = [job.as_raw_handle()];
        let security = SECURITY_CAPABILITIES {
            AppContainerSid: container.sid,
            Capabilities: null_mut(),
            CapabilityCount: 0,
            Reserved: 0,
        };
        // Without this, the container could use whatever is open to all apps.
        let strict: u32 = 1; // PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT
        let attributes: [(u32, *const c_void, usize); 4] = [
            (
                PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY,
                (&raw const strict).cast(),
                size_of_val(&strict),
            ),
            (
                PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
                (&raw const security).cast(),
                size_of_val(&security),
            ),
            (
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                handles.as_ptr().cast(),
                size_of_val(&handles),
            ),
            (
                PROC_THREAD_ATTRIBUTE_JOB_LIST,
                jobs.as_ptr().cast(),
                size_of_val(&jobs),
            ),
        ];
        let mut size = 0;
        // This first call only tells the size.
        InitializeProcThreadAttributeList(null_mut(), attributes.len() as u32, 0, &mut size);
        let mut space = vec![0usize; size.div_ceil(size_of::<usize>())];
        let list = space.as_mut_ptr().cast();
        check(InitializeProcThreadAttributeList(
            list,
            attributes.len() as u32,
            0,
            &mut size,
        ))?;

        let mut start: STARTUPINFOEXW = std::mem::zeroed();
        start.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        start.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        start.StartupInfo.hStdInput = handles[0];
        start.StartupInfo.hStdOutput = handles[1];
        start.StartupInfo.hStdError = handles[2];
        start.lpAttributeList = list;

        // Paths cannot have quotes on Windows.
        let line = format!(
            "\"{}\" {WORKER} \"{}\" {}",
            program.display(),
            library.display(),
            limits.memory
        );
        let mut line = wide(line.as_ref());
        // The system needs these two to start a container. The worker removes
        // them before it loads the plugin.
        let mut environment = Vec::new();
        for name in ["LOCALAPPDATA", "SystemRoot"] {
            if let Some(value) = std::env::var_os(name) {
                environment.extend(format!("{name}=").encode_utf16());
                environment.extend(value.encode_wide().chain([0]));
            }
        }
        environment.extend([0, 0]);
        let folder = wide(program.parent().unwrap_or(program).as_os_str());
        let mut made: PROCESS_INFORMATION = std::mem::zeroed();
        let result = attributes
            .iter()
            .try_for_each(|(what, value, size)| {
                check(UpdateProcThreadAttribute(
                    list,
                    0,
                    *what as usize,
                    *value,
                    *size,
                    null_mut(),
                    null(),
                ))
            })
            .and_then(|()| {
                check(CreateProcessW(
                    wide(program.as_os_str()).as_ptr(),
                    line.as_mut_ptr(),
                    null(),
                    null(),
                    1,
                    EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW,
                    environment.as_ptr().cast(),
                    folder.as_ptr(),
                    &start.StartupInfo,
                    &mut made,
                ))
            });
        DeleteProcThreadAttributeList(list);
        result?;
        drop(owned(made.hThread)?);
        let process = Process {
            input: input.into(),
            process: owned(made.hProcess)?,
            job,
            _container: container,
        };
        Ok((process, memory, output.into()))
    }
}

fn wide(text: &std::ffi::OsStr) -> Vec<u16> {
    text.encode_wide().chain([0]).collect()
}

/// Removes `\\?\`, which not every function understands.
fn plain(path: &Path) -> PathBuf {
    let text = path.to_string_lossy();
    match text.strip_prefix(r"\\?\") {
        Some(rest) if !rest.starts_with("UNC") => rest.into(),
        _ => path.into(),
    }
}
