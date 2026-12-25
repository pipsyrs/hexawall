use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use hexawall_core::WirePath;
use hexawall_platform::{LockError, is_locked, lockable, set_locked};
use serde::Serialize;
use tauri::{AppHandle, Manager};
use tauri_plugin_dialog::DialogExt;

use crate::error::{AppError, in_background};
use crate::store;

const FILE: &str = "protected.json";

/// Held while the list changes, since the password dialog can stay open for long.
#[derive(Default)]
pub struct ProtectState(Mutex<()>);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Protection {
    Locked,
    /// Someone removed the lock outside the app.
    Unlocked,
    /// Deleted, or on a disk that is not connected.
    Missing,
}

#[derive(Debug, Serialize)]
pub struct ProtectedItem {
    path: WirePath,
    state: Protection,
}

impl From<LockError> for AppError {
    fn from(e: LockError) -> Self {
        match e {
            LockError::Refused => Self::new("lock_refused"),
            LockError::Missing => Self::new("file_gone"),
            LockError::Cancelled => Self::new("lock_cancelled"),
            LockError::Unsupported => Self::new("lock_unsupported"),
            LockError::Incomplete(_) => Self::new("lock_incomplete"),
            LockError::Io(e) => Self::with("lock_failed", e),
        }
    }
}

/// Files and folders the user locked. The state always comes from the disk.
struct Protected {
    file: PathBuf,
    paths: Vec<PathBuf>,
}

impl Protected {
    fn load(file: PathBuf) -> Self {
        let paths: Vec<WirePath> = store::load(&file).unwrap_or_default();
        Self {
            file,
            paths: paths.iter().filter_map(WirePath::to_path_buf).collect(),
        }
    }

    fn save(&self) -> Result<(), AppError> {
        let paths: Vec<_> = self
            .paths
            .iter()
            .map(|p| WirePath::from(p.as_path()))
            .collect();
        store::save(&self.file, &paths).map_err(|e| AppError::with("lock_failed", e))
    }

    fn items(&self) -> Vec<ProtectedItem> {
        self.paths
            .iter()
            .map(|path| ProtectedItem {
                path: path.as_path().into(),
                state: match is_locked(path) {
                    Ok(true) => Protection::Locked,
                    Ok(false) => Protection::Unlocked,
                    Err(_) => Protection::Missing,
                },
            })
            .collect()
    }

    fn lock(&mut self, path: &Path, home: &Path) -> Result<(), AppError> {
        let path = lockable(path, home)?;
        // Listed first, so that nothing is ever locked without a way to unlock it.
        if !self.paths.contains(&path) {
            self.paths.push(path.clone());
            self.save()?;
        }
        let result = set_locked(&path, true);
        if result.is_err() && matches!(is_locked(&path), Ok(false)) {
            self.forget(&path)?;
        }
        Ok(result?)
    }

    /// The list is an ordinary file, so its paths are checked again.
    fn unlock(&mut self, path: &Path, home: &Path) -> Result<(), AppError> {
        if !self.paths.iter().any(|known| known == path) {
            return Err(AppError::new("lock_refused"));
        }
        if matches!(is_locked(path), Ok(true)) {
            set_locked(&lockable(path, home)?, false)?;
        }
        self.forget(path)
    }

    fn forget(&mut self, path: &Path) -> Result<(), AppError> {
        self.paths.retain(|known| known != path);
        self.save()
    }
}

/// Runs `work` on the list and returns the list as it is afterwards.
async fn with_list(
    app: AppHandle,
    work: impl FnOnce(&AppHandle, &mut Protected, &Path) -> Result<(), AppError> + Send + 'static,
) -> Result<Vec<ProtectedItem>, AppError> {
    in_background(move || {
        let failed = |e| AppError::with("lock_failed", e);
        let file = app.path().app_data_dir().map_err(failed)?.join(FILE);
        let home = app.path().home_dir().map_err(failed)?;
        let state = app.state::<ProtectState>();
        let _held = state.0.lock().unwrap_or_else(PoisonError::into_inner);
        let mut list = Protected::load(file);
        work(&app, &mut list, &home)?;
        Ok(list.items())
    })
    .await
}

#[tauri::command]
pub async fn list_protected(app: AppHandle) -> Result<Vec<ProtectedItem>, AppError> {
    with_list(app, |_, _, _| Ok(())).await
}

/// The system dialog chooses the path, so the window cannot lock anything on its own.
#[tauri::command]
pub async fn protect(app: AppHandle, folder: bool) -> Result<Vec<ProtectedItem>, AppError> {
    with_list(app, move |app, list, home| {
        let dialog = app.dialog().file();
        let picked = if folder {
            dialog.blocking_pick_folder()
        } else {
            dialog.blocking_pick_file()
        };
        match picked.and_then(|path| path.into_path().ok()) {
            Some(path) => list.lock(&path, home),
            None => Ok(()),
        }
    })
    .await
}

/// Locks an item again whose lock was removed outside the app.
#[tauri::command]
pub async fn protect_again(app: AppHandle, path: WirePath) -> Result<Vec<ProtectedItem>, AppError> {
    with_list(app, move |_, list, home| {
        match path.to_path_buf().filter(|path| list.paths.contains(path)) {
            Some(path) => list.lock(&path, home),
            None => Err(AppError::new("lock_refused")),
        }
    })
    .await
}

#[tauri::command]
pub async fn unprotect(app: AppHandle, path: WirePath) -> Result<Vec<ProtectedItem>, AppError> {
    with_list(app, move |_, list, home| {
        let path = path.to_path_buf().ok_or(AppError::new("lock_refused"))?;
        list.unlock(&path, home)
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_listed_items_can_be_unlocked() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().canonicalize().unwrap().join("a");
        std::fs::write(&path, "x").unwrap();
        let file = home.path().join("list/protected.json");

        let mut list = Protected::load(file.clone());
        let refused = Err(AppError::new("lock_refused"));
        assert_eq!(list.unlock(&path, home.path()), refused);
        assert_eq!(list.lock(home.path(), home.path()), refused);
        assert!(!file.exists());

        list.paths = vec![path.clone(), home.path().join("gone")];
        list.save().unwrap();
        let mut list = Protected::load(file.clone());
        let states: Vec<_> = list.items().iter().map(|item| item.state).collect();
        assert_eq!(states, [Protection::Unlocked, Protection::Missing]);
        // Neither needs a password, because nothing is locked.
        list.unlock(&path, home.path()).unwrap();
        list.unlock(&home.path().join("gone"), home.path()).unwrap();
        assert!(Protected::load(file).paths.is_empty());
    }
}
