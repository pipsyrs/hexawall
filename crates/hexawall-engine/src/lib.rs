//! Malware detection: known hashes, YARA rules, heuristics, and archive contents.
//!
//! This code reads hostile input. Only the sandboxed worker may depend on it.

mod archive;
mod blocks;
mod hashes;
mod heuristics;
mod session;
mod signatures;
mod zstd;

pub use hashes::{HashList, HashListError};
pub use session::Session;
pub use signatures::{Engine, EngineError};
