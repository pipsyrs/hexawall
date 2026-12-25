use std::fs::{self, Metadata};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use hexawall_platform::{is_owned_only_by_user, same_disk};

use crate::Amount;

/// A folder whose contents may go. The folder itself stays.
pub struct Place {
    folder: PathBuf,
    skipped: Vec<String>,
}

impl Place {
    pub fn folder(folder: impl Into<PathBuf>) -> Self {
        Self {
            folder: folder.into(),
            skipped: Vec::new(),
        }
    }

    /// Leaves out some names directly inside the folder.
    pub fn without(mut self, names: &[&str]) -> Self {
        self.skipped = names.iter().map(|&name| name.to_owned()).collect();
        self
    }
}

pub struct Sweep {
    /// Files changed after this moment stay.
    before: Option<SystemTime>,
    remove: bool,
    pub failed: u64,
}

impl Sweep {
    pub fn new(before: Option<SystemTime>, remove: bool) -> Self {
        Self {
            before,
            remove,
            failed: 0,
        }
    }

    /// Returns what was found, or removed, for each name directly in the folder.
    pub fn run(&mut self, place: &Place) -> Vec<(String, Amount)> {
        // A link here would lead to files that are not junk.
        let Ok(root) = fs::symlink_metadata(&place.folder) else {
            return Vec::new();
        };
        if !root.is_dir() {
            return Vec::new();
        }
        let Ok(entries) = fs::read_dir(&place.folder) else {
            return Vec::new();
        };
        entries
            .flatten()
            .filter_map(|entry| {
                let name = entry.file_name().to_string_lossy().into_owned();
                if place.skipped.contains(&name) {
                    return None;
                }
                let mut amount = Amount::default();
                self.visit(&entry.path(), &root, &mut amount);
                Some((name, amount))
            })
            .collect()
    }

    /// Returns whether the entry is gone.
    fn visit(&mut self, path: &Path, root: &Metadata, amount: &mut Amount) -> bool {
        let Ok(metadata) = fs::symlink_metadata(path) else {
            return false;
        };
        // In a shared folder such as /tmp, other people's files are none of our
        // business, and a folder they can write to could change under our feet.
        if !is_owned_only_by_user(&metadata) || !same_disk(&metadata, root) {
            return false;
        }
        if metadata.is_dir() {
            return self.visit_folder(path, &metadata, root, amount);
        }
        // Sockets and pipes belong to running programs.
        if !(metadata.is_file() || metadata.is_symlink()) || !self.is_old(&metadata) {
            return false;
        }
        if self.remove && fs::remove_file(path).is_err() {
            self.failed += 1;
            return false;
        }
        amount.files += 1;
        amount.bytes += metadata.len();
        self.remove
    }

    fn visit_folder(
        &mut self,
        path: &Path,
        metadata: &Metadata,
        root: &Metadata,
        amount: &mut Amount,
    ) -> bool {
        // Checked first, since removing the contents makes the folder look new.
        let old = self.is_old(metadata);
        let Ok(entries) = fs::read_dir(path) else {
            return false;
        };
        let mut empty = true;
        for entry in entries.flatten() {
            empty &= self.visit(&entry.path(), root, amount);
        }
        self.remove && old && empty && fs::remove_dir(path).is_ok()
    }

    fn is_old(&self, metadata: &Metadata) -> bool {
        self.before
            .zip(hexawall_platform::last_change(metadata))
            .is_some_and(|(before, changed)| changed <= before)
    }
}
