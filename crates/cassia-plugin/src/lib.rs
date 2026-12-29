//! Rules in native libraries.
//!
//! # Writing a plugin
//!
//! A plugin is a `cdylib` crate that uses the same rules as any other Cassia
//! crate and exports them:
//!
//! ```
//! use cassia_core::rule::{RuleSet, should};
//! use http::header::CACHE_CONTROL;
//!
//! fn rules() -> RuleSet {
//!     [should("acme/cache", "Successful answers should say how to cache them.")
//!         .class(2)
//!         .check(|x| match x.response.headers.has(&CACHE_CONTROL) {
//!             true => Ok(()),
//!             false => Err("Cache-Control is missing".into()),
//!         })]
//!     .into_iter()
//!     .collect()
//! }
//! cassia_plugin::export!(rules);
//! ```
//!
//! Depend on this crate with `default-features = false`. Other languages use
//! `include/cassia_plugin.h`. Rules that compare exchanges do not work in
//! plugins yet.
//!
//! # Running plugins
//!
//! [`Plugin::start`] runs a library in a separate process. That process gives
//! up its rights *before* it loads the library, because code in a library can
//! run as soon as it is loaded. If the rights cannot be given up, the plugin
//! does not run. There is no way to switch this off.

pub mod abi;
pub mod kit;
pub mod wire;

#[cfg(feature = "host")]
mod host;
#[cfg(feature = "host")]
mod worker;

#[cfg(feature = "host")]
pub use host::{Limits, Plugin, sha256};
#[cfg(feature = "host")]
pub use worker::run_if_worker;
