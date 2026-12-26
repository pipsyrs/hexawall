use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, MutexGuard, PoisonError};

use hexawall_core::WirePath;
use hexawall_quarantine::{Error, Finding, Item, ItemId, Vault};
use serde::Serialize;
use tauri::{AppHandle, Manager, State};
use tauri_plugin_dialog::DialogExt;

use crate::error::{AppError, in_background};

/// Threats of the last scan and of real-time protection. The window names them by number, so it can only
/// move files that were really reported.
#[derive(Default)]
pub struct Findings(Mutex<Numbered>);

#[derive(Default)]
struct Numbered {
    /// Never reused, so a late request cannot hit a finding of a newer scan.
    next: u64,
    items: BTreeMap<u64, Finding>,
    /// From real-time protection, so a new scan does not replace them.
    kept: BTreeSet<u64>,
}

impl Findings {
    fn lock(&self) -> MutexGuard<'_, Numbered> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Forgets the last scan.
    pub fn clear(&self) {
        let Numbered { items, kept, .. } = &mut *self.lock();
        items.retain(|id, _| kept.contains(id));
    }

    /// Like `add`, but stays until `forget`.
    pub fn keep(&self, finding: Finding) -> u64 {
        let id = self.add(finding);
        self.lock().kept.insert(id);
        id
    }

    pub fn forget(&self, id: u64) {
        let mut findings = self.lock();
        findings.items.remove(&id);
        findings.kept.remove(&id);
    }

    pub fn add(&self, finding: Finding) -> u64 {
        let mut findings = self.lock();
        let id = findings.next;
        findings.next += 1;
        findings.items.insert(id, finding);
        id
    }

    fn get(&self, id: u64) -> Option<Finding> {
        self.lock().items.get(&id).cloned()
    }
}

#[derive(Serialize)]
pub struct Outcome {
    id: u64,
    /// The new item in quarantine.
    item: Option<ItemId>,
    error: Option<AppError>,
}

#[derive(Serialize)]
pub struct QuarantineList {
    items: Vec<Item>,
    damaged: usize,
}

impl From<Error> for AppError {
    fn from(e: Error) -> Self {
        match e {
            Error::Changed => Self::new("file_changed"),
            Error::Gone => Self::new("file_gone"),
            Error::Denied => Self::new("file_denied"),
            Error::Protected => Self::new("file_protected"),
            Error::Exists => Self::new("restore_exists"),
            Error::NoFolder => Self::new("restore_no_folder"),
            Error::Damaged => Self::new("item_damaged"),
            Error::Unknown => Self::new("item_unknown"),
            Error::Full => Self::new("disk_full"),
            Error::Io(e) => Self::with("quarantine_failed", e),
        }
    }
}

/// Reports each file separately, since one failure says nothing about the rest.
#[tauri::command]
pub async fn quarantine_threats(
    findings: State<'_, Findings>,
    ids: Vec<u64>,
) -> Result<Vec<Outcome>, AppError> {
    let chosen: Vec<_> = ids.into_iter().map(|id| (id, findings.get(id))).collect();
    in_background(move || {
        let vault = Vault::of_user()?;
        Ok(chosen
            .into_iter()
            .map(|(id, finding)| {
                let result = match finding {
                    Some(finding) => vault.quarantine(&finding),
                    None => Err(Error::Changed),
                };
                let (item, error) = match result {
                    Ok(item) => (Some(item.id), None),
                    Err(e) => (None, Some(e.into())),
                };
                Outcome { id, item, error }
            })
            .collect())
    })
    .await
}

#[tauri::command]
pub async fn list_quarantine() -> Result<QuarantineList, AppError> {
    in_background(|| {
        let listing = Vault::of_user()?.list()?;
        Ok(QuarantineList {
            items: listing.items,
            damaged: listing.damaged,
        })
    })
    .await
}

/// Returns where the file went, or nothing if the user closed the folder dialog.
#[tauri::command]
pub async fn restore_item(
    app: AppHandle,
    id: ItemId,
    elsewhere: bool,
) -> Result<Option<WirePath>, AppError> {
    in_background(move || {
        let folder = if elsewhere {
            let picked = app.dialog().file().blocking_pick_folder();
            let Some(folder) = picked.and_then(|path| path.into_path().ok()) else {
                return Ok(None);
            };
            Some(folder)
        } else {
            None
        };
        let path = Vault::of_user()?.restore(id, folder.as_deref())?;
        Ok(Some(WirePath::from(path.as_path())))
    })
    .await
}

#[tauri::command]
pub async fn delete_items(ids: Vec<ItemId>) -> Result<(), AppError> {
    in_background(move || {
        let vault = Vault::of_user()?;
        for id in ids {
            match vault.delete(id) {
                // Someone else already removed it, which is what was asked for.
                Ok(()) | Err(Error::Unknown) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    })
    .await
}

/// The findings are managed by the app, so scans reach them through the handle.
pub fn findings(app: &AppHandle) -> State<'_, Findings> {
    app.state()
}

#[cfg(test)]
mod tests {
    use super::*;
    use hexawall_core::Verdict;

    #[test]
    fn numbers_of_an_older_scan_are_never_reused() {
        let findings = Findings::default();
        let finding = Finding {
            path: "/tmp/a".into(),
            sha256: None,
            verdict: Verdict::Malicious,
            detections: Vec::new(),
        };
        let old = findings.add(finding.clone());
        assert!(findings.get(old).is_some());
        findings.clear();
        let new = findings.add(finding.clone());
        assert_ne!(old, new);
        assert!(findings.get(old).is_none());

        let kept = findings.keep(finding);
        findings.clear();
        assert!(findings.get(new).is_none());
        assert!(findings.get(kept).is_some());
        findings.forget(kept);
        assert!(findings.get(kept).is_none());
    }
}
