use std::fs::File;
use std::io;
use std::path::Path;

/// A file held open so that the file that was checked is the one removed, even
/// if another program puts something else at the same path meanwhile.
pub struct HeldFile {
    file: File,
    #[cfg(unix)]
    folder: std::os::fd::OwnedFd,
    #[cfg(unix)]
    name: std::ffi::OsString,
}

impl HeldFile {
    /// Fails with `InvalidInput` for links, folders, and special files.
    pub fn open(path: &Path) -> io::Result<Self> {
        let held = Self::open_raw(path)?;
        if held.file.metadata()?.is_file() {
            Ok(held)
        } else {
            Err(not_regular())
        }
    }

    pub fn file(&self) -> &File {
        &self.file
    }
}

fn not_regular() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "not a regular file")
}

#[cfg(unix)]
impl HeldFile {
    fn open_raw(path: &Path) -> io::Result<Self> {
        use nix::errno::Errno;
        use nix::fcntl::{OFlag, open, openat};
        use nix::sys::stat::Mode;

        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
            return Err(not_regular());
        };
        let folder = open(
            parent,
            OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
            Mode::empty(),
        )?;
        let flags = OFlag::O_RDONLY
            | OFlag::O_NOFOLLOW
            | OFlag::O_NONBLOCK
            | OFlag::O_NOCTTY
            | OFlag::O_CLOEXEC;
        let file = match openat(&folder, name, flags, Mode::empty()) {
            Ok(file) => File::from(file),
            Err(Errno::ELOOP) => return Err(not_regular()),
            Err(e) => return Err(e.into()),
        };
        Ok(Self {
            file,
            folder,
            name: name.to_owned(),
        })
    }

    /// Fails with `InvalidInput` if the path now holds a different file.
    pub fn remove(self) -> io::Result<()> {
        use nix::fcntl::AtFlags;
        use nix::sys::stat::{fstat, fstatat};
        use nix::unistd::{UnlinkatFlags, unlinkat};

        let checked = fstat(&self.file)?;
        let current = fstatat(
            &self.folder,
            self.name.as_os_str(),
            AtFlags::AT_SYMLINK_NOFOLLOW,
        )?;
        if (checked.st_dev, checked.st_ino) != (current.st_dev, current.st_ino) {
            return Err(not_regular());
        }
        unlinkat(
            &self.folder,
            self.name.as_os_str(),
            UnlinkatFlags::NoRemoveDir,
        )?;
        Ok(())
    }
}

#[cfg(windows)]
impl HeldFile {
    fn open_raw(path: &Path) -> io::Result<Self> {
        use std::os::windows::fs::OpenOptionsExt;

        const GENERIC_READ: u32 = 0x8000_0000;
        const DELETE: u32 = 0x0001_0000;
        const FILE_SHARE_READ: u32 = 0x0000_0001;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        // Nobody may write, rename, or delete the file while it is held.
        let file = std::fs::OpenOptions::new()
            .access_mode(GENERIC_READ | DELETE)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        Ok(Self { file })
    }

    pub fn remove(self) -> io::Result<()> {
        use std::os::windows::io::AsRawHandle;

        use windows::Win32::Foundation::HANDLE;
        use windows::Win32::Storage::FileSystem::{
            FileDispositionInfo, FileDispositionInfoEx, SetFileInformationByHandle,
        };

        // FILE_DISPOSITION_FLAG_DELETE, _POSIX_SEMANTICS, _IGNORE_READONLY_ATTRIBUTE
        let flags: u32 = 0x01 | 0x02 | 0x10;
        let delete: u8 = 1;
        let handle = HANDLE(self.file.as_raw_handle());
        // SAFETY: the handle is open, and `flags` has the layout and size of
        // FILE_DISPOSITION_INFO_EX.
        let modern = unsafe {
            SetFileInformationByHandle(handle, FileDispositionInfoEx, (&raw const flags).cast(), 4)
        };
        if modern.is_ok() {
            return Ok(());
        }
        // Drives formatted as FAT only know the older request.
        // SAFETY: as above, for FILE_DISPOSITION_INFO, which is one BOOLEAN.
        unsafe {
            SetFileInformationByHandle(handle, FileDispositionInfo, (&raw const delete).cast(), 1)
        }?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn removes_the_held_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a");
        fs::write(&path, "x").unwrap();
        HeldFile::open(&path).unwrap().remove().unwrap();
        assert!(!path.exists());
        assert!(HeldFile::open(dir.path()).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn keeps_a_file_that_took_the_same_name() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a");
        fs::write(&path, "bad").unwrap();
        let held = HeldFile::open(&path).unwrap();
        let other = dir.path().join("b");
        fs::write(&other, "precious").unwrap();
        fs::rename(&other, &path).unwrap();
        assert!(held.remove().is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "precious");
    }

    #[cfg(unix)]
    #[test]
    fn a_folder_swapped_for_a_link_does_not_redirect_the_removal() {
        let dir = tempfile::tempdir().unwrap();
        let [folder, moved, victim] = ["folder", "moved", "victim"].map(|n| dir.path().join(n));
        fs::create_dir(&folder).unwrap();
        fs::create_dir(&victim).unwrap();
        fs::write(folder.join("a"), "bad").unwrap();
        fs::write(victim.join("a"), "precious").unwrap();
        let held = HeldFile::open(&folder.join("a")).unwrap();
        fs::rename(&folder, &moved).unwrap();
        std::os::unix::fs::symlink(&victim, &folder).unwrap();
        held.remove().unwrap();
        assert!(!moved.join("a").exists());
        assert!(victim.join("a").exists());
    }

    #[cfg(unix)]
    #[test]
    fn links_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        fs::write(&target, "x").unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let error = HeldFile::open(&link).err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }
}
