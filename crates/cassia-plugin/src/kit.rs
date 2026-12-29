//! What [`export!`](crate::export) uses inside of a plugin.

use std::ffi::c_void;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::OnceLock;

use cassia_core::rule::{BatchFinding, BatchResult, RuleSet};

use crate::abi::Write;
use crate::wire;

/// The rules of the plugin, made when first needed.
pub static RULES: OnceLock<RuleSet> = OnceLock::new();

/// Exports the rules that a function returns as a Cassia plugin.
#[macro_export]
macro_rules! export {
    ($rules:path) => {
        /// The entry point for Cassia.
        #[unsafe(no_mangle)]
        pub extern "C" fn cassia_plugin() -> *const $crate::abi::PluginV1 {
            unsafe extern "C" fn describe(
                context: *mut ::std::ffi::c_void,
                write: $crate::abi::Write,
            ) -> i32 {
                unsafe { $crate::kit::describe($rules, context, write) }
            }
            unsafe extern "C" fn check(
                batch: *const u8,
                length: usize,
                context: *mut ::std::ffi::c_void,
                write: $crate::abi::Write,
            ) -> i32 {
                unsafe { $crate::kit::check($rules, batch, length, context, write) }
            }
            static PLUGIN: $crate::abi::PluginV1 = $crate::abi::PluginV1 {
                abi: $crate::abi::ABI,
                size: ::std::mem::size_of::<$crate::abi::PluginV1>() as u32,
                describe,
                check,
            };
            &PLUGIN
        }
    };
}

/// Runs code that must not unwind into C and writes its result.
unsafe fn guarded(
    context: *mut c_void,
    write: Write,
    f: impl FnOnce() -> Result<Vec<u8>, String>,
) -> i32 {
    let result = catch_unwind(AssertUnwindSafe(f)).unwrap_or_else(|panic| {
        let text = panic.downcast_ref::<String>().map(String::as_str);
        let text = text
            .or_else(|| panic.downcast_ref::<&str>().copied())
            .unwrap_or("unknown reason");
        Err(format!("a rule panicked: {text}"))
    });
    let (code, out) = match result {
        Ok(out) => (0, out),
        Err(message) => (1, message.into_bytes()),
    };
    unsafe { write(context, out.as_ptr(), out.len()) };
    code
}

/// Writes the descriptions of the rules.
///
/// # Safety
///
/// `write` must accept `context`.
pub unsafe fn describe(rules: fn() -> RuleSet, context: *mut c_void, write: Write) -> i32 {
    unsafe {
        guarded(context, write, || {
            let metas: Vec<_> = RULES
                .get_or_init(rules)
                .rules
                .iter()
                .map(|r| r.meta())
                .collect();
            serde_json::to_vec(&metas).map_err(|e| e.to_string())
        })
    }
}

/// Judges a batch.
///
/// # Safety
///
/// `batch` must point to `length` bytes and `write` must accept `context`.
pub unsafe fn check(
    rules: fn() -> RuleSet,
    batch: *const u8,
    length: usize,
    context: *mut c_void,
    write: Write,
) -> i32 {
    unsafe {
        guarded(context, write, || {
            let bytes = std::slice::from_raw_parts(batch, length);
            let (active, exchanges) =
                wire::decode_batch(bytes).ok_or("the batch could not be read")?;
            let rules = &RULES.get_or_init(rules).rules;
            let mut result = BatchResult::default();
            for id in active {
                let rule = rules.get(id as usize).ok_or("there is no such rule")?;
                let mut applied = 0;
                for (i, x) in exchanges.iter().enumerate() {
                    if !rule.meta().matches(x) || !rule.applies(x) {
                        continue;
                    }
                    applied += 1;
                    if let Err(message) = rule.check(x) {
                        result.findings.push(BatchFinding {
                            rule: id,
                            exchange: i as u32,
                            message,
                        });
                    }
                }
                result.applied.push(applied);
            }
            Ok(wire::encode_result(&result))
        })
    }
}
