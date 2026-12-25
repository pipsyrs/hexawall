//! Locks files and folders with the strongest means each system offers without
//! a service: nobody can change, rename, or delete them until they are unlocked.
//!
//! The work is done by the system's own tools, and the result is read back
//! from the disk instead of trusting them.

use std::io;
use std::path::{Path, PathBuf};

#[derive(Debug, thiserror::Error)]
pub enum LockError {
    #[error("this place must stay changeable")]
    Refused,
    #[error("the file does not exist")]
    Missing,
    /// The password dialog was closed, or this account may not do this.
    #[error("permission was not given")]
    Cancelled,
    #[error("this disk does not support locking")]
    Unsupported,
    #[error("{0} files are not in the wanted state")]
    Incomplete(u64),
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// Resolves a path and refuses places whose lock would break the system, other
/// people's files, or the settings of programs.
pub fn lockable(path: &Path, home: &Path) -> Result<PathBuf, LockError> {
    let found = |e: io::Error| match e.kind() {
        io::ErrorKind::NotFound => LockError::Missing,
        _ => LockError::Io(e),
    };
    let path = path.canonicalize().map_err(found)?;
    let home = home.canonicalize().map_err(found)?;
    if home.starts_with(&path) || crate::is_system_path(&path) || !is_mine(&path)? {
        return Err(LockError::Refused);
    }
    if let Ok(inside) = path.strip_prefix(&home)
        && let Some(first) = inside.components().next()
    {
        let first = first.as_os_str().to_string_lossy();
        let holds_settings = first.starts_with('.')
            || (cfg!(target_os = "macos") && first == "Library")
            || (cfg!(windows) && first.eq_ignore_ascii_case("AppData"));
        if holds_settings {
            return Err(LockError::Refused);
        }
    }
    Ok(path)
}

#[cfg(unix)]
fn is_mine(path: &Path) -> io::Result<bool> {
    use std::os::unix::fs::MetadataExt;
    Ok(path.symlink_metadata()?.uid() == nix::unistd::geteuid().as_raw())
}

/// Windows refuses the change itself when the file belongs to someone else.
#[cfg(windows)]
fn is_mine(_: &Path) -> io::Result<bool> {
    Ok(true)
}

/// Expects a path from `lockable`. Waits for the user if a password is needed.
pub fn set_locked(path: &Path, locked: bool) -> Result<(), LockError> {
    let output = os::command(path, locked).output()?;
    if os::was_refused(&output.status) {
        return Err(LockError::Cancelled);
    }
    #[cfg(windows)]
    os::guard_names(path);
    // The tools also fail for links and pipes, which cannot be locked and do
    // not need to be, so their exit code says little.
    if is_locked(path)? != locked {
        return Err(LockError::Unsupported);
    }
    match count_different(path, locked) {
        0 => Ok(()),
        count => Err(LockError::Incomplete(count)),
    }
}

pub fn is_locked(path: &Path) -> io::Result<bool> {
    os::is_locked(path)
}

fn count_different(path: &Path, locked: bool) -> u64 {
    // The rule on a Windows folder covers everything inside.
    if cfg!(windows) || !path.is_dir() {
        return 0;
    }
    let Ok(entries) = std::fs::read_dir(path) else {
        return 1;
    };
    entries
        .flatten()
        .map(|entry| match entry.file_type() {
            Ok(kind) if kind.is_dir() || kind.is_file() => {
                let path = entry.path();
                let differs = is_locked(&path).is_ok_and(|now| now != locked);
                let inside = if kind.is_dir() {
                    count_different(&path, locked)
                } else {
                    0
                };
                u64::from(differs) + inside
            }
            _ => 0,
        })
        .sum()
}

#[cfg(target_os = "linux")]
mod os {
    use std::ffi::CString;
    use std::io;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;
    use std::process::{Command, ExitStatus};

    use nix::libc;

    /// Only an administrator may set the immutable flag, so malware running as
    /// the user cannot remove it without the password.
    pub fn command(path: &Path, locked: bool) -> Command {
        let mut command = Command::new("/usr/bin/pkexec");
        command
            .args(["/usr/bin/chattr", "-R", "-f"])
            .arg(if locked { "+i" } else { "-i" })
            .arg("--")
            .arg(path);
        command
    }

    pub fn was_refused(status: &ExitStatus) -> bool {
        matches!(status.code(), Some(126 | 127))
    }

    pub fn is_locked(path: &Path) -> io::Result<bool> {
        let path = CString::new(path.as_os_str().as_bytes())?;
        // SAFETY: all fields are plain numbers, for which zero is valid.
        let mut info: libc::statx = unsafe { std::mem::zeroed() };
        // SAFETY: `path` is a valid C string and `info` a valid out pointer.
        let result = unsafe {
            libc::statx(
                libc::AT_FDCWD,
                path.as_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
                libc::STATX_BASIC_STATS,
                &mut info,
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(info.stx_attributes & libc::STATX_ATTR_IMMUTABLE as u64 != 0)
    }
}

#[cfg(target_os = "macos")]
mod os {
    use std::io;
    use std::os::macos::fs::MetadataExt;
    use std::path::Path;
    use std::process::{Command, ExitStatus};

    /// The same flag as "Locked" in Finder. It needs no password, so it stops
    /// ordinary programs but not malware that removes it on purpose.
    pub fn command(path: &Path, locked: bool) -> Command {
        let mut command = Command::new("/usr/bin/chflags");
        command
            .args(["-R", if locked { "uchg" } else { "nouchg" }])
            .arg(path);
        command
    }

    pub fn was_refused(_: &ExitStatus) -> bool {
        false
    }

    pub fn is_locked(path: &Path) -> io::Result<bool> {
        const UF_IMMUTABLE: u32 = 0x2;
        Ok(path.symlink_metadata()?.st_flags() & UF_IMMUTABLE != 0)
    }
}

#[cfg(windows)]
mod os {
    use std::io;
    use std::path::{Path, PathBuf};
    use std::process::{Command, ExitStatus};

    const EVERYONE: &str = "*S-1-1-0";

    fn icacls(path: &Path) -> Command {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
        let mut command = Command::new(PathBuf::from(root).join(r"System32\icacls.exe"));
        command.arg(path).creation_flags(CREATE_NO_WINDOW);
        command
    }

    /// Denies writing and deleting to everyone. The owner can undo this, so it
    /// stops ordinary programs but not malware that removes it on purpose.
    pub fn command(path: &Path, locked: bool) -> Command {
        let mut command = icacls(path);
        if locked {
            let inherit = if path.is_dir() { "(OI)(CI)" } else { "" };
            command.args([
                "/deny",
                &format!("{EVERYONE}:{inherit}(DE,DC,WD,AD,WEA,WA)"),
            ]);
        } else {
            command.args(["/remove:d", EVERYONE]);
        }
        command
    }

    pub fn was_refused(_: &ExitStatus) -> bool {
        false
    }

    pub fn is_locked(path: &Path) -> io::Result<bool> {
        path.symlink_metadata()?;
        denies(path, "WD")
    }

    /// Windows deletes and renames a file if its folder allows that, whatever
    /// the rules of the file say. So the folder must not allow it while
    /// something directly inside is locked. Other files keep their own rights.
    pub fn guard_names(path: &Path) {
        // Fails for folders of the administrator, which do not allow it anyway.
        if let Some(folder) = path.parent() {
            let _ = guard(folder);
        }
        if path.is_dir() {
            let _ = guard(path);
        }
    }

    fn guard(folder: &Path) -> io::Result<()> {
        // Its own lock already covers this.
        if is_locked(folder)? {
            return Ok(());
        }
        let mut command = icacls(folder);
        if denies(&folder.join("*"), "WD")? {
            command.args(["/deny", &format!("{EVERYONE}:(DC)")]);
        } else if denies(folder, "DC")? {
            command.args(["/remove:d", EVERYONE]);
        } else {
            return Ok(());
        }
        command.output().map(drop)
    }

    /// Whether a rule forbids this right, such as `Everyone:(DENY)(WD,DC)`.
    fn denies(path: &Path, right: &str) -> io::Result<bool> {
        let output = icacls(path).arg("/c").output()?;
        Ok(String::from_utf8_lossy(&output.stdout)
            .lines()
            .filter(|line| line.contains("(DENY)"))
            .filter_map(|line| line.trim_end().rsplit_once('('))
            .any(|(_, rights)| rights.trim_end_matches(')').split(',').any(|r| r == right)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_places_that_must_stay_changeable() {
        let base = tempfile::tempdir().unwrap();
        let home = base.path().join("home");
        for folder in ["Documents/work", ".config/app"] {
            std::fs::create_dir_all(home.join(folder)).unwrap();
        }
        let check = |path: &Path| lockable(path, &home);
        assert!(check(&home.join("Documents/work")).is_ok());
        assert!(check(&home.join("Documents")).is_ok());
        for path in [&home, base.path(), &home.join(".config/app")] {
            assert!(matches!(check(path), Err(LockError::Refused)), "{path:?}");
        }
        assert!(matches!(
            check(&home.join("missing")),
            Err(LockError::Missing)
        ));
        #[cfg(unix)]
        {
            // Also through a link.
            let link = home.join("Documents/link");
            std::os::unix::fs::symlink(home.join(".config"), &link).unwrap();
            assert!(matches!(check(&link), Err(LockError::Refused)));
            assert!(matches!(check(Path::new("/etc")), Err(LockError::Refused)));
        }
    }

    #[test]
    fn ordinary_files_are_not_locked() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a"), "x").unwrap();
        assert!(!is_locked(&dir.path().join("a")).unwrap());
        assert!(!is_locked(dir.path()).unwrap());
        assert!(is_locked(&dir.path().join("b")).is_err());
        assert_eq!(count_different(dir.path(), false), 0);
        // Windows folders pass their lock on, so nothing inside is counted.
        let expected = if cfg!(windows) { 0 } else { 1 };
        assert_eq!(count_different(dir.path(), true), expected);
    }

    /// Linux needs the administrator's password for this.
    #[cfg(any(windows, target_os = "macos"))]
    #[test]
    fn locked_folders_cannot_be_changed_until_unlocked() {
        let base = tempfile::tempdir().unwrap();
        let base = base.path().canonicalize().unwrap();
        let folder = base.join("work");
        std::fs::create_dir(&folder).unwrap();
        let file = folder.join("a");
        std::fs::write(&file, "x").unwrap();

        set_locked(&folder, true).unwrap();
        let locked = is_locked(&folder).unwrap() && is_locked(&file).unwrap();
        let changed = [
            std::fs::write(&file, "y").is_ok(),
            std::fs::write(folder.join("b"), "y").is_ok(),
            std::fs::rename(&file, folder.join("c")).is_ok(),
            std::fs::remove_file(&file).is_ok(),
            std::fs::rename(&folder, base.join("moved")).is_ok(),
        ];
        let readable = std::fs::read(&file).is_ok_and(|text| text == b"x");
        // Unlocked before checking, so that the folder can always be removed.
        set_locked(&folder, false).unwrap();
        assert!(locked && readable);
        assert_eq!(changed, [false; 5]);
        assert!(!is_locked(&folder).unwrap() && !is_locked(&file).unwrap());
        std::fs::write(&file, "z").unwrap();
        std::fs::remove_file(&file).unwrap();
    }

    /// The folder around it stays open, which must not weaken the lock.
    #[cfg(any(windows, target_os = "macos"))]
    #[test]
    fn a_single_locked_file_cannot_be_changed_until_unlocked() {
        let base = tempfile::tempdir().unwrap();
        let base = base.path().canonicalize().unwrap();
        let (file, other) = (base.join("a"), base.join("other"));
        std::fs::write(&file, "x").unwrap();
        std::fs::write(&other, "x").unwrap();

        set_locked(&file, true).unwrap();
        let folder_locked = is_locked(&base).unwrap();
        let changed = [
            std::fs::write(&file, "y").is_ok(),
            std::fs::rename(&file, base.join("b")).is_ok(),
            std::fs::remove_file(&file).is_ok(),
        ];
        let other_removed = std::fs::remove_file(&other).is_ok();
        if file.exists() {
            set_locked(&file, false).unwrap();
        }
        assert_eq!(changed, [false; 3]);
        assert!(other_removed && !folder_locked, "only this file is locked");
        std::fs::remove_file(&file).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_command_cannot_be_misread() {
        let command = os::command(Path::new("/home/me/-R $(x)"), true);
        let args: Vec<_> = command.get_args().collect();
        let expected = [
            "/usr/bin/chattr",
            "-R",
            "-f",
            "+i",
            "--",
            "/home/me/-R $(x)",
        ];
        assert_eq!(args, expected);
    }
}
