//! The sandbox of macOS, known as Seatbelt.
//!
//! Apple marks `sandbox_init` as deprecated without offering another way for
//! command line programs; browsers rely on it as well.

use std::ffi::{CStr, CString, c_char, c_int};
use std::path::Path;

unsafe extern "C" {
    fn sandbox_init(profile: *const c_char, flags: u64, error: *mut *mut c_char) -> c_int;
    fn sandbox_free_error(error: *mut c_char);
}

/// Gives up everything that is not listed here.
const PROFILE: &str = r#"(version 1)
(deny default)
(deny network*)
(deny process-fork)
(deny process-exec*)
(allow sysctl-read)
(allow file-read* file-map-executable
    (literal LIBRARY)
    (subpath "/usr/lib")
    (subpath "/System/Library")
    (subpath "/System/Volumes/Preboot/Cryptexes/OS/System/Library")
    (subpath "/System/Volumes/Preboot/Cryptexes/OS/usr/lib")
    (subpath "/System/Cryptexes/OS/System/Library")
    (subpath "/System/Cryptexes/OS/usr/lib"))
(allow file-read-metadata (path-ancestors LIBRARY))
"#;

pub fn down(library: &Path) -> Result<(), String> {
    let path = library
        .to_str()
        .ok_or("the path of the library is not UTF-8")?;
    if path.contains(['"', '\\']) || path.chars().any(char::is_control) {
        return Err("the path of the library has characters that are not allowed".into());
    }
    let profile = PROFILE.replace("LIBRARY", &format!("\"{path}\""));
    let profile = CString::new(profile).map_err(|e| e.to_string())?;
    // SAFETY: the profile is a C string; the error is freed after its use.
    unsafe {
        let mut error = std::ptr::null_mut();
        if sandbox_init(profile.as_ptr(), 0, &mut error) == 0 {
            return Ok(());
        }
        if error.is_null() {
            return Err("unknown reason".into());
        }
        let text = CStr::from_ptr(error).to_string_lossy().into_owned();
        sandbox_free_error(error);
        Err(text)
    }
}
