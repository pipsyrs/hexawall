//! How the app was started.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use hexawall_platform::{AUTOSTART, MINIMIZED};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Launch {
    /// By the system after signing in, not by the user.
    pub at_login: bool,
    /// Without showing the window.
    pub minimized: bool,
    /// Existing files or folders to scan right away.
    pub paths: Vec<PathBuf>,
}

impl Launch {
    /// `arguments` without the program itself, which `folder` helps to resolve.
    pub fn new(arguments: impl IntoIterator<Item = OsString>, folder: &Path) -> Self {
        let mut launch = Self::default();
        for argument in arguments {
            if argument == AUTOSTART {
                launch.at_login = true;
            } else if argument == MINIMIZED {
                // Entries written by the first release have only this option.
                launch.at_login = true;
                launch.minimized = true;
            } else {
                let path = folder.join(argument);
                launch
                    .paths
                    .extend(std::path::absolute(path).ok().filter(|path| path.exists()));
            }
        }
        launch
    }

    pub fn of_this_process() -> Self {
        let folder = std::env::current_dir().unwrap_or_default();
        Self::new(std::env::args_os().skip(1), &folder)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_are_told_apart_from_paths() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a"), "").unwrap();
        let parse =
            |arguments: &[&str]| Launch::new(arguments.iter().map(OsString::from), dir.path());

        assert_eq!(parse(&[]), Launch::default());
        let by_system = parse(&["--autostart"]);
        assert!(by_system.at_login && !by_system.minimized);
        let by_first_release = parse(&["--minimized"]);
        assert!(by_first_release.at_login && by_first_release.minimized);
        let by_user = parse(&["a", "missing"]);
        assert!(!by_user.at_login);
        assert_eq!(by_user.paths, [dir.path().join("a")]);
    }
}
