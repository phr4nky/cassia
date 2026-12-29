//! The C interface; see `include/cassia_plugin.h`.

use std::ffi::c_void;

/// Version of the interface.
pub const ABI: u32 = 1;

/// Takes output.
pub type Write = unsafe extern "C" fn(context: *mut c_void, data: *const u8, length: usize);

/// What a plugin exports.
#[repr(C)]
pub struct PluginV1 {
    /// [`ABI`].
    pub abi: u32,
    /// Size of this structure.
    pub size: u32,
    /// Writes the descriptions of the rules as JSON.
    pub describe: unsafe extern "C" fn(context: *mut c_void, write: Write) -> i32,
    /// Judges a batch and writes the findings.
    pub check: unsafe extern "C" fn(
        batch: *const u8,
        length: usize,
        context: *mut c_void,
        write: Write,
    ) -> i32,
}

/// The exported function.
pub type Entry = unsafe extern "C" fn() -> *const PluginV1;

/// Name of the exported function.
pub const ENTRY: &str = "cassia_plugin";
