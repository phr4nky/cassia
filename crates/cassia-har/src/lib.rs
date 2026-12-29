//! Reads and writes HTTP Archive (HAR) files as streams.

mod read;
mod write;

pub use read::{Summary, read};
pub use write::{Writer, entry};
