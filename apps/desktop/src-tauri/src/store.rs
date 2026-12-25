//! Small JSON files in the user's own configuration folder.

use std::path::Path;
use std::{fs, io};

use serde::{Serialize, de::DeserializeOwned};

/// Returns `None` when the file is missing or unreadable. A damaged file is
/// kept under another name so nothing the user wrote is lost.
pub fn load<T: DeserializeOwned>(path: &Path) -> Option<T> {
    let text = fs::read(path).ok()?;
    match serde_json::from_slice(&text) {
        Ok(value) => Some(value),
        Err(e) => {
            eprintln!("hexawall-desktop: ignoring damaged {}: {e}", path.display());
            let _ = fs::rename(path, path.with_extension("damaged.json"));
            None
        }
    }
}

/// Writes to a temporary file first, so a crash never leaves half a file.
pub fn save<T: Serialize>(path: &Path, value: &T) -> io::Result<()> {
    if let Some(folder) = path.parent() {
        fs::create_dir_all(folder)?;
    }
    let temporary = path.with_extension("tmp");
    fs::write(&temporary, serde_json::to_vec_pretty(value)?)?;
    fs::rename(&temporary, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saves_and_loads() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("new/value.json");
        assert_eq!(load::<u32>(&path), None);
        save(&path, &7).unwrap();
        save(&path, &8).unwrap();
        assert_eq!(load::<u32>(&path), Some(8));
    }

    #[test]
    fn damaged_file_is_set_aside() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("value.json");
        fs::write(&path, "{ not json").unwrap();
        assert_eq!(load::<u32>(&path), None);
        assert!(!path.exists());
        assert!(dir.path().join("value.damaged.json").exists());
    }
}
