use std::fs::{File, OpenOptions};
use std::io;
use std::path::Path;

/// Opens a regular file without following a link in the last path component.
pub fn open_for_scan(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    no_follow(&mut options);
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    Ok(file)
}

#[cfg(unix)]
fn no_follow(options: &mut OpenOptions) {
    use nix::fcntl::OFlag;
    use std::os::unix::fs::OpenOptionsExt;
    // O_NONBLOCK keeps a file swapped for a FIFO from blocking the worker.
    options.custom_flags((OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_NOCTTY).bits());
}

#[cfg(windows)]
fn no_follow(options: &mut OpenOptions) {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
}

/// Directories that hold no real files, or repeat files found elsewhere.
pub fn is_virtual_directory(path: &Path) -> bool {
    const PATHS: &[&str] = if cfg!(target_os = "linux") {
        &["/proc", "/sys"]
    } else if cfg!(target_os = "macos") {
        &["/System/Volumes/Data"]
    } else {
        &[]
    };
    PATHS.iter().any(|p| path == Path::new(p))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opens_files_but_not_directories() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a");
        std::fs::write(&path, "x").unwrap();
        assert!(open_for_scan(&path).is_ok());
        assert!(open_for_scan(dir.path()).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn refuses_links_and_pipes() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        std::fs::write(&target, "x").unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(open_for_scan(&link).is_err());

        let status = std::process::Command::new("mkfifo")
            .arg(dir.path().join("pipe"))
            .status()
            .unwrap();
        assert!(status.success());
        assert!(open_for_scan(&dir.path().join("pipe")).is_err());
    }
}
