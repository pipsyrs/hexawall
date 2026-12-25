//! Facts about files that decide whether they may be cleaned up.

use std::fs::Metadata;
use std::path::Path;
use std::time::SystemTime;

/// The current user owns this, and nobody else can add or swap what is inside.
#[cfg(unix)]
pub fn is_owned_only_by_user(metadata: &Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;

    let user = nix::unistd::geteuid().as_raw();
    let group = nix::unistd::getegid().as_raw();
    if metadata.uid() != user {
        return false;
    }
    let sticky = metadata.mode() & 0o1000 != 0;
    let open_to_all = metadata.mode() & 0o002 != 0;
    let open_to_group = metadata.mode() & 0o020 != 0 && metadata.gid() != group;
    !metadata.is_dir() || sticky || !(open_to_all || open_to_group)
}

/// The folders used on Windows are private to the account.
#[cfg(windows)]
pub fn is_owned_only_by_user(metadata: &Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;

    // Junctions lead elsewhere, just like links.
    const REPARSE_POINT: u32 = 0x400;
    metadata.file_attributes() & REPARSE_POINT == 0
}

#[cfg(unix)]
pub fn same_disk(a: &Metadata, b: &Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    a.dev() == b.dev()
}

/// Only junctions cross disks on Windows, and those are never entered.
#[cfg(windows)]
pub fn same_disk(_: &Metadata, _: &Metadata) -> bool {
    true
}

/// When the file was last written or put in its place, whichever is later.
/// An unpacked file keeps its old date, so that date alone would mislead.
pub fn last_change(metadata: &Metadata) -> Option<SystemTime> {
    let modified = metadata.modified().ok()?;
    Some(modified.max(placed(metadata)?))
}

#[cfg(unix)]
fn placed(metadata: &Metadata) -> Option<SystemTime> {
    use std::os::unix::fs::MetadataExt;
    use std::time::Duration;

    let seconds = u64::try_from(metadata.ctime()).ok()?;
    let nanos = u32::try_from(metadata.ctime_nsec()).ok()?;
    SystemTime::UNIX_EPOCH.checked_add(Duration::new(seconds, nanos))
}

#[cfg(windows)]
fn placed(metadata: &Metadata) -> Option<SystemTime> {
    metadata.created().ok()
}

/// How much a file really holds. Some files claim to be huge but are mostly holes.
pub fn stored_size(path: &Path) -> u64 {
    let Ok(metadata) = std::fs::symlink_metadata(path) else {
        return 0;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        metadata.len().min(metadata.blocks().saturating_mul(512))
    }
    #[cfg(windows)]
    metadata.len()
}
