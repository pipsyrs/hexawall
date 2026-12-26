#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use hexawall_core::{Detection, DetectionSource, Verdict};
use hexawall_quarantine::{Error, Finding, ItemId, Vault};
use sha2::{Digest, Sha256};

struct Setup {
    dir: tempfile::TempDir,
    vault: Vault,
}

impl Setup {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let vault = Vault::new(dir.path().join("vault"));
        fs::create_dir(dir.path().join("files")).unwrap();
        Self { dir, vault }
    }

    fn file(&self, name: &str, content: &[u8]) -> Finding {
        let folder = self.dir.path().join("files").canonicalize().unwrap();
        let path = folder.join(name);
        fs::write(&path, content).unwrap();
        finding(&path, content)
    }

    /// Everything in the vault except the lock file and the list of restored content.
    fn vault_files(&self) -> Vec<PathBuf> {
        let Ok(entries) = fs::read_dir(self.dir.path().join("vault")) else {
            return Vec::new();
        };
        entries
            .map(|e| e.unwrap().path())
            .filter(|p| !p.ends_with("lock") && !p.ends_with("allowed.json"))
            .collect()
    }

    fn vault_file(&self, id: ItemId, extension: &str) -> PathBuf {
        self.dir.path().join(format!("vault/{id}.{extension}"))
    }
}

fn finding(path: &Path, content: &[u8]) -> Finding {
    let hash = Sha256::digest(content);
    Finding {
        path: path.to_owned(),
        sha256: Some(hash.iter().map(|b| format!("{b:02x}")).collect()),
        verdict: Verdict::Malicious,
        detections: vec![Detection {
            verdict: Verdict::Malicious,
            source: DetectionSource::Hash,
            rule: "Test".into(),
            reason: "test".into(),
            member: None,
        }],
    }
}

#[test]
fn quarantined_file_comes_back_unchanged() {
    let setup = Setup::new();
    let content = b"marker of a dangerous program ".repeat(9000);
    let finding = setup.file("bad.exe", &content);
    let time = SystemTime::UNIX_EPOCH + Duration::from_secs(1_600_000_000);
    let file = fs::File::options().write(true).open(&finding.path).unwrap();
    file.set_modified(time).unwrap();
    drop(file);

    let item = setup.vault.quarantine(&finding).unwrap();
    assert!(!finding.path.exists());
    assert_eq!(item.size, content.len() as u64);
    let blob = fs::read(setup.vault_file(item.id, "blob")).unwrap();
    assert!(!blob.windows(16).any(|w| w == &content[..16]));

    let listing = setup.vault.list().unwrap();
    assert_eq!((listing.items, listing.damaged), (vec![item.clone()], 0));

    let restored = setup.vault.restore(item.id, None).unwrap();
    assert_eq!(restored, finding.path);
    assert_eq!(fs::read(&restored).unwrap(), content);
    assert_eq!(fs::metadata(&restored).unwrap().modified().unwrap(), time);
    assert!(setup.vault_files().is_empty());
}

#[test]
fn deleted_item_is_gone_for_good() {
    let setup = Setup::new();
    let item = setup.vault.quarantine(&setup.file("a", b"x")).unwrap();
    setup.vault.delete(item.id).unwrap();
    assert!(setup.vault_files().is_empty());
    assert!(matches!(setup.vault.delete(item.id), Err(Error::Unknown)));
    let restored = setup.vault.restore(item.id, None);
    assert!(matches!(restored, Err(Error::Unknown)));
}

#[test]
fn file_changed_after_the_scan_is_left_alone() {
    let setup = Setup::new();
    let finding = setup.file("report.txt", b"bad");
    fs::write(&finding.path, "now my real work").unwrap();
    let result = setup.vault.quarantine(&finding);
    assert!(matches!(result, Err(Error::Changed)));
    assert_eq!(fs::read(&finding.path).unwrap(), b"now my real work");
    assert!(setup.vault_files().is_empty());

    fs::remove_file(&finding.path).unwrap();
    assert!(matches!(setup.vault.quarantine(&finding), Err(Error::Gone)));
    fs::create_dir(&finding.path).unwrap();
    assert!(setup.vault.quarantine(&finding).is_err());
}

#[test]
fn unverified_file_is_left_alone() {
    let setup = Setup::new();
    let mut finding = setup.file("a", b"x");
    finding.sha256 = None;
    assert!(setup.vault.quarantine(&finding).is_err());
    assert!(finding.path.exists());
}

#[test]
fn restoring_never_replaces_a_file() {
    let setup = Setup::new();
    let finding = setup.file("a", b"bad");
    let item = setup.vault.quarantine(&finding).unwrap();
    fs::write(&finding.path, "newer").unwrap();
    let result = setup.vault.restore(item.id, None);
    assert!(matches!(result, Err(Error::Exists)));
    assert_eq!(fs::read(&finding.path).unwrap(), b"newer");

    let elsewhere = setup.dir.path().join("elsewhere");
    let missing = setup.vault.restore(item.id, Some(&elsewhere));
    assert!(matches!(missing, Err(Error::NoFolder)));
    fs::create_dir(&elsewhere).unwrap();
    let restored = setup.vault.restore(item.id, Some(&elsewhere)).unwrap();
    assert_eq!(fs::read(restored).unwrap(), b"bad");
    assert_eq!(fs::read(&finding.path).unwrap(), b"newer");
}

#[test]
fn damaged_copy_is_not_restored() {
    let setup = Setup::new();
    let finding = setup.file("a", b"bad");
    let item = setup.vault.quarantine(&finding).unwrap();
    let blob = setup.vault_file(item.id, "blob");
    let mut bytes = fs::read(&blob).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    fs::write(&blob, bytes).unwrap();
    let result = setup.vault.restore(item.id, None);
    assert!(matches!(result, Err(Error::Damaged)));
    assert!(!finding.path.exists());

    fs::write(setup.vault_file(item.id, "json"), "{").unwrap();
    let listing = setup.vault.list().unwrap();
    assert_eq!((listing.items.len(), listing.damaged), (0, 1));
}

#[test]
fn leftovers_of_an_interrupted_quarantine_are_removed() {
    let setup = Setup::new();
    let kept = setup.vault.quarantine(&setup.file("a", b"1")).unwrap();
    let orphan: ItemId = "0123456789abcdef0123456789abcdef".parse().unwrap();
    fs::write(setup.vault_file(orphan, "blob"), "half").unwrap();
    fs::write(setup.vault_file(orphan, "tmp"), "{").unwrap();
    setup.vault.quarantine(&setup.file("b", b"2")).unwrap();
    assert!(!setup.vault_file(orphan, "blob").exists());
    assert!(!setup.vault_file(orphan, "tmp").exists());
    assert!(setup.vault_file(kept.id, "blob").exists());
    assert_eq!(setup.vault.list().unwrap().items.len(), 2);
}

#[test]
fn parallel_quarantines_do_not_disturb_each_other() {
    let setup = Setup::new();
    let findings: Vec<_> = (0..12u8)
        .map(|i| setup.file(&format!("f{i}"), &vec![i; 100_000]))
        .collect();
    std::thread::scope(|scope| {
        for finding in &findings {
            scope.spawn(|| setup.vault.quarantine(finding).unwrap());
        }
    });
    let items = setup.vault.list().unwrap().items;
    assert_eq!(items.len(), findings.len());
    for item in items {
        setup.vault.restore(item.id, None).unwrap();
    }
    assert!(findings.iter().all(|f| f.path.exists()));
}

#[cfg(unix)]
mod unix {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o7777
    }

    #[test]
    fn permissions_return_without_special_rights() {
        let setup = Setup::new();
        let finding = setup.file("a", b"x");
        fs::set_permissions(&finding.path, fs::Permissions::from_mode(0o4750)).unwrap();
        let item = setup.vault.quarantine(&finding).unwrap();
        assert_eq!(mode(&setup.dir.path().join("vault")), 0o700);
        assert_eq!(mode(&setup.vault_file(item.id, "blob")), 0o600);
        assert_eq!(mode(&setup.vault_file(item.id, "json")), 0o600);
        setup.vault.restore(item.id, None).unwrap();
        assert_eq!(mode(&finding.path), 0o750);
    }

    #[test]
    fn links_are_never_followed() {
        let setup = Setup::new();
        let finding = setup.file("a", b"bad");
        let precious = setup.dir.path().join("precious");
        fs::write(&precious, "bad").unwrap();
        fs::remove_file(&finding.path).unwrap();
        symlink(&precious, &finding.path).unwrap();
        let result = setup.vault.quarantine(&finding);
        assert!(matches!(result, Err(Error::Changed)));
        assert!(precious.exists());

        fs::remove_file(&finding.path).unwrap();
        fs::write(&finding.path, "bad").unwrap();
        let item = setup.vault.quarantine(&finding).unwrap();
        let planted = setup.dir.path().join("planted");
        symlink(&planted, &finding.path).unwrap();
        let result = setup.vault.restore(item.id, None);
        assert!(matches!(result, Err(Error::Exists)));
        assert!(!planted.exists());
    }

    #[test]
    fn file_that_cannot_be_removed_leaves_no_copy() {
        let setup = Setup::new();
        let finding = setup.file("a", b"bad");
        let folder = finding.path.parent().unwrap();
        fs::set_permissions(folder, fs::Permissions::from_mode(0o500)).unwrap();
        let result = setup.vault.quarantine(&finding);
        fs::set_permissions(folder, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(matches!(result, Err(Error::Denied)));
        assert!(finding.path.exists());
        assert!(setup.vault_files().is_empty());
    }

    #[test]
    fn system_files_are_refused() {
        let setup = Setup::new();
        let link = setup.dir.path().join("link");
        symlink("/usr/bin", &link).unwrap();
        for path in ["/usr/bin/env".into(), link.join("env")] {
            let finding = finding(&path, &fs::read(&path).unwrap());
            let result = setup.vault.quarantine(&finding);
            assert!(matches!(result, Err(Error::Protected)), "{path:?}");
        }
    }
}

#[test]
fn restored_content_is_allowed_until_it_is_quarantined_again() {
    let setup = Setup::new();
    let found = setup.file("a", b"content");
    let hash = found.sha256.clone().unwrap();
    let item = setup.vault.quarantine(&found).unwrap();
    assert!(!setup.vault.is_allowed(&hash));

    setup.vault.restore(item.id, None).unwrap();
    assert!(setup.vault.is_allowed(&hash));
    assert!(!setup.vault.is_allowed("other"));

    setup.vault.quarantine(&found).unwrap();
    assert!(!setup.vault.is_allowed(&hash));
}
