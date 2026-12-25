//! Types shared by every HexaWall crate.

mod path;
mod report;
mod text;

pub use path::WirePath;
pub use report::{Detection, DetectionSource, FileReport, Issue, IssueKind, Limits, Verdict};
pub use text::escape_untrusted;
