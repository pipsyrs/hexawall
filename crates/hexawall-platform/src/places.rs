//! Where malware tends to settle, and which disks belong to this computer.
//! Paths may not exist; callers filter them.

use std::path::{Path, PathBuf};

/// Where the app keeps its data, the same folder Tauri uses except on Windows:
/// there, data stays on this computer instead of following a roaming account.
pub fn data_folder() -> Option<PathBuf> {
    const NAME: &str = "io.github.pipsyrs.hexawall";
    let base = if cfg!(windows) {
        PathBuf::from(std::env::var_os("LOCALAPPDATA")?)
    } else if cfg!(target_os = "macos") {
        std::env::home_dir()?.join("Library/Application Support")
    } else {
        std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .or_else(|| Some(std::env::home_dir()?.join(".local/share")))?
    };
    base.is_absolute().then(|| base.join(NAME))
}

/// Files the operating system needs. Removing one on a false alarm could keep
/// the computer from starting. Expects a path without links in its folders.
pub fn is_system_path(path: &Path) -> bool {
    if cfg!(windows) {
        // Paths are not case sensitive, and resolved ones start with \\?\.
        let plain = |path: &str| path.trim_start_matches(r"\\?\").to_lowercase();
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned());
        let (path, root) = (plain(&path.to_string_lossy()), plain(&root));
        return path == root
            || path.starts_with(&format!(r"{root}\"))
                && !path.starts_with(&format!(r"{root}\temp\"));
    }
    let folders: &[&str] = if cfg!(target_os = "macos") {
        &["/System", "/usr", "/bin", "/sbin"]
    } else {
        &[
            "/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/boot",
        ]
    };
    folders.iter().any(|folder| path.starts_with(folder)) && !path.starts_with("/usr/local")
}

/// Folders whose contents start by themselves.
pub fn autostart_folders(home: &Path) -> Vec<PathBuf> {
    let (personal, shared): (&[&str], &[&str]) = if cfg!(target_os = "linux") {
        (
            &[
                ".config/autostart",
                ".config/systemd/user",
                ".local/share/systemd/user",
            ],
            &[
                "/etc/xdg/autostart",
                "/etc/systemd/system",
                "/etc/init.d",
                "/etc/cron.d",
                "/etc/cron.hourly",
                "/etc/cron.daily",
                "/etc/cron.weekly",
                "/etc/cron.monthly",
            ],
        )
    } else if cfg!(target_os = "macos") {
        (
            &["Library/LaunchAgents"],
            &[
                "/Library/LaunchAgents",
                "/Library/LaunchDaemons",
                "/Library/StartupItems",
            ],
        )
    } else {
        (
            &[r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"],
            &[r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp"],
        )
    };
    personal
        .iter()
        .map(|p| home.join(p))
        .chain(shared.iter().map(PathBuf::from))
        .collect()
}

pub fn temporary_folders() -> Vec<PathBuf> {
    let mut folders = vec![std::env::temp_dir()];
    if cfg!(target_os = "linux") {
        folders.extend(["/tmp", "/var/tmp", "/dev/shm"].map(PathBuf::from));
    }
    folders
}

/// Folders where programs are installed, unpacked, or put in place by hand.
/// Those of the system are left out, since only the system changes them.
pub fn program_folders(home: &Path) -> Vec<PathBuf> {
    if cfg!(windows) {
        let known = ["ProgramFiles", "ProgramFiles(x86)"]
            .into_iter()
            .filter_map(std::env::var_os)
            .map(PathBuf::from);
        return known
            .chain([home.join(r"AppData\Local\Programs")])
            .collect();
    }
    let (personal, shared): (&[&str], &[&str]) = if cfg!(target_os = "macos") {
        (&["Applications"], &["/Applications", "/usr/local/bin"])
    } else {
        (
            &[".local/bin", "bin", ".local/share/applications"],
            &["/opt", "/usr/local/bin", "/usr/local/sbin"],
        )
    };
    personal
        .iter()
        .map(|folder| home.join(folder))
        .chain(shared.iter().map(PathBuf::from))
        .collect()
}

#[cfg(unix)]
pub fn local_disks() -> Vec<PathBuf> {
    vec![PathBuf::from("/")]
}

#[cfg(windows)]
pub fn local_disks() -> Vec<PathBuf> {
    use std::os::windows::ffi::OsStrExt;

    use windows::Win32::Storage::FileSystem::GetDriveTypeW;
    use windows::core::PCWSTR;

    const DRIVE_FIXED: u32 = 3;
    ('A'..='Z')
        .map(|letter| PathBuf::from(format!(r"{letter}:\")))
        .filter(|disk| {
            let name: Vec<u16> = disk.as_os_str().encode_wide().chain([0]).collect();
            // SAFETY: `name` ends with a null and outlives the call.
            unsafe { GetDriveTypeW(PCWSTR(name.as_ptr())) == DRIVE_FIXED }
        })
        .collect()
}

/// Network folders, which a scan of this computer should not wander into.
pub fn remote_mounts() -> Vec<PathBuf> {
    if !cfg!(target_os = "linux") {
        return Vec::new();
    }
    std::fs::read_to_string("/proc/self/mounts")
        .map(|table| parse_remote_mounts(&table))
        .unwrap_or_default()
}

fn parse_remote_mounts(table: &str) -> Vec<PathBuf> {
    const REMOTE: &[&str] = &[
        "nfs", "nfs4", "cifs", "smb3", "smbfs", "9p", "ceph", "afs", "davfs",
    ];
    table
        .lines()
        .filter_map(|line| {
            let mut fields = line.split(' ').skip(1);
            let (folder, kind) = (fields.next()?, fields.next()?);
            // FUSE is also used for local disks such as NTFS, so only known names count.
            let remote_fuse = ["sshfs", "rclone", "s3fs", "gvfsd-fuse"]
                .iter()
                .any(|name| kind == format!("fuse.{name}"));
            (REMOTE.contains(&kind) || remote_fuse).then(|| PathBuf::from(unescape(folder)))
        })
        .collect()
}

/// The kernel writes spaces and similar characters as three octal digits.
fn unescape(text: &str) -> String {
    [
        ("\\040", " "),
        ("\\011", "\t"),
        ("\\012", "\n"),
        ("\\134", "\\"),
    ]
    .iter()
    .fold(text.to_owned(), |text, (code, c)| text.replace(code, c))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_network_folders_are_remote() {
        let table = "/dev/sda1 / ext4 rw 0 0\n\
                     nas:/data /mnt/My\\040NAS nfs4 rw 0 0\n\
                     me@host: /home/me/remote fuse.sshfs rw 0 0\n\
                     /dev/sdb1 /media/usb fuseblk rw 0 0\n\
                     broken\n";
        let expected = ["/mnt/My NAS", "/home/me/remote"].map(PathBuf::from);
        assert_eq!(parse_remote_mounts(table), expected);
    }

    #[test]
    fn there_is_a_disk_to_scan() {
        assert!(local_disks().iter().any(|disk| disk.is_dir()));
    }
}
