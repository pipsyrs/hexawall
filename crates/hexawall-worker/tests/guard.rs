#![allow(clippy::unwrap_used)]

use std::any::Any;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::sync::{PoisonError, RwLock};
use std::time::Duration;

use hexawall_core::Verdict;
use hexawall_guard::{Caught, Guard, GuardEvent, GuardOptions};
use hexawall_quarantine::Vault;

const LONG: Duration = Duration::from_secs(30);
/// Long enough for a harmless file to be noticed and checked.
const QUIET: Duration = Duration::from_secs(3);

fn eicar() -> String {
    [
        r"X5O!P%@AP[4\PZX54(P^)7CC)7}$",
        "EICAR-STANDARD-ANTIVIRUS",
        "-TEST-FILE!$H+H*",
    ]
    .concat()
}

/// Every guard sees the programs of all tests, so one that starts malware runs alone.
static TURN: RwLock<()> = RwLock::new(());

struct Setup {
    dir: tempfile::TempDir,
    events: Receiver<GuardEvent>,
    _guard: Guard,
    _turn: Box<dyn Any>,
}

impl Setup {
    fn new(prepare: impl FnOnce(&Path, &mut GuardOptions)) -> Self {
        let turn = TURN.read().unwrap_or_else(PoisonError::into_inner);
        Self::with_turn(Box::new(turn), prepare)
    }

    fn with_turn(turn: Box<dyn Any>, prepare: impl FnOnce(&Path, &mut GuardOptions)) -> Self {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("watched")).unwrap();
        let worker = PathBuf::from(env!("CARGO_BIN_EXE_hexawall-worker"));
        let folders = vec![dir.path().join("watched"), dir.path().join("later")];
        let mut options = GuardOptions::new(worker, folders, vault(dir.path()));
        options.look_again = Duration::from_secs(1);
        // A test must never stop or move a program of whoever runs it.
        options.exclusions = hexawall_platform::running_programs();
        prepare(dir.path(), &mut options);

        let (tx, events) = channel();
        let guard = Guard::start(options, move |event| {
            let _ = tx.send(event);
        })
        .unwrap();
        let setup = Self {
            dir,
            events,
            _guard: guard,
            _turn: turn,
        };
        assert!(matches!(
            setup.events.recv_timeout(LONG),
            Ok(GuardEvent::Ready)
        ));
        setup
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn caught(&self) -> Caught {
        match self.events.recv_timeout(LONG) {
            Ok(GuardEvent::Caught(caught)) => *caught,
            other => panic!("expected a detection, got {other:?}"),
        }
    }

    fn assert_silent(&self) {
        let event = self.events.recv_timeout(QUIET);
        assert!(matches!(event, Err(RecvTimeoutError::Timeout)), "{event:?}");
    }
}

fn vault(dir: &Path) -> Vault {
    Vault::new(dir.join("vault"))
}

#[test]
fn new_malware_is_locked_away_and_other_files_stay() {
    let setup = Setup::new(|_, _| {});
    fs::write(setup.path("watched/good.txt"), "hello").unwrap();
    fs::write(setup.path("watched/bad.com"), eicar()).unwrap();

    let caught = setup.caught();
    assert_eq!(caught.finding.path.file_name().unwrap(), "bad.com");
    assert!(caught.item.is_some() && caught.error.is_none());
    assert!(!setup.path("watched/bad.com").exists());
    assert!(setup.path("watched/good.txt").exists());
    assert_eq!(vault(setup.dir.path()).list().unwrap().items.len(), 1);
}

#[test]
fn malware_is_found_in_folders_that_are_moved_in_or_created_later() {
    let setup = Setup::new(|_, _| {});
    let unpacked = setup.path("unpacked/deep/er");
    fs::create_dir_all(&unpacked).unwrap();
    fs::write(unpacked.join("bad.com"), eicar()).unwrap();
    fs::rename(setup.path("unpacked"), setup.path("watched/unpacked")).unwrap();
    assert!(setup.caught().item.is_some());
    assert!(!setup.path("watched/unpacked/deep/er/bad.com").exists());

    // Written before the new folder can be watched.
    fs::create_dir_all(setup.path("watched/a/b/c")).unwrap();
    fs::write(setup.path("watched/a/b/c/bad.com"), eicar()).unwrap();
    assert!(setup.caught().item.is_some());

    fs::create_dir(setup.path("later")).unwrap();
    fs::write(setup.path("later/bad.com"), eicar()).unwrap();
    assert!(setup.caught().item.is_some());

    // The same name now belongs to another folder.
    fs::remove_dir_all(setup.path("watched")).unwrap();
    fs::create_dir(setup.path("watched")).unwrap();
    std::thread::sleep(QUIET);
    fs::write(setup.path("watched/bad.com"), eicar()).unwrap();
    assert!(setup.caught().item.is_some());
}

#[test]
fn a_download_is_checked_once_it_gets_its_final_name() {
    let setup = Setup::new(|_, _| {});
    fs::write(setup.path("part"), eicar()).unwrap();
    fs::rename(setup.path("part"), setup.path("watched/setup.exe")).unwrap();
    assert!(setup.caught().item.is_some());
}

#[test]
fn a_restored_file_is_left_alone() {
    let setup = Setup::new(|_, _| {});
    fs::write(setup.path("watched/mine.com"), eicar()).unwrap();
    let item = setup.caught().item.unwrap();
    let restored = vault(setup.dir.path()).restore(item.id, None).unwrap();
    setup.assert_silent();
    assert!(restored.exists());
}

#[test]
fn suspicious_files_are_reported_but_stay() {
    let setup = Setup::new(|_, _| {});
    let path = setup.path("watched/invoice.pdf.exe");
    fs::write(&path, "not a program").unwrap();
    let caught = setup.caught();
    assert_eq!(caught.finding.verdict, Verdict::Suspicious);
    assert!(caught.item.is_none() && caught.error.is_none());
    assert!(path.exists());
    // Saving it again is not news.
    fs::write(&path, "not a program").unwrap();
    setup.assert_silent();
}

#[test]
fn suspicious_files_are_locked_away_if_the_user_wants_that() {
    let setup = Setup::new(|_, options| options.block_suspicious = true);
    let path = setup.path("watched/invoice.pdf.exe");
    fs::write(&path, "not a program").unwrap();
    assert!(setup.caught().item.is_some());
    assert!(!path.exists());
}

#[test]
fn excluded_places_and_the_vault_are_not_touched() {
    let setup = Setup::new(|dir, options| {
        options.folders.push(dir.to_owned());
        options.exclusions.push(dir.join("watched/skip"));
    });
    fs::create_dir(setup.path("watched/skip")).unwrap();
    fs::write(setup.path("watched/skip/bad.com"), eicar()).unwrap();
    setup.assert_silent();
    assert!(setup.path("watched/skip/bad.com").exists());
}

#[test]
fn a_missing_worker_is_reported_once() {
    let setup = Setup::new(|dir, options| {
        options.worker = dir.join("missing");
    });
    fs::write(setup.path("watched/a"), "a").unwrap();
    fs::write(setup.path("watched/b"), "b").unwrap();
    assert!(matches!(
        setup.events.recv_timeout(LONG),
        Ok(GuardEvent::Trouble(_))
    ));
    setup.assert_silent();
}

/// The settings wait for this, and so does the user.
#[test]
fn protection_ends_quickly_even_while_it_is_busy() {
    let Setup {
        dir,
        events: _events,
        _guard: guard,
        _turn,
    } = Setup::new(|_, _| {});
    for number in 0..200 {
        fs::write(dir.path().join(format!("watched/{number}")), "x").unwrap();
    }
    let started = std::time::Instant::now();
    drop(guard);
    assert!(started.elapsed() < Duration::from_secs(1), "{started:?}");
}

/// Text at the end of a program does not keep it from running.
#[cfg(target_os = "linux")]
#[test]
fn running_malware_is_stopped() {
    let turn = TURN.write().unwrap_or_else(PoisonError::into_inner);
    let setup = Setup::with_turn(Box::new(turn), |_, _| {});
    let program = setup.path("elsewhere");
    let mut content = fs::read("/bin/sleep").unwrap();
    content.extend(
        ["sekurlsa::", "logonpasswords lsadump", "::sam"]
            .concat()
            .as_bytes(),
    );
    fs::write(&program, content).unwrap();
    fs::set_permissions(
        &program,
        std::os::unix::fs::PermissionsExt::from_mode(0o755),
    )
    .unwrap();

    let mut child = std::process::Command::new(&program)
        .arg("60")
        .spawn()
        .unwrap();
    let ended = std::thread::spawn(move || child.wait().unwrap());
    let caught = setup.caught();
    assert_eq!(caught.stopped, 1, "{caught:?}");
    assert!(caught.item.is_some());
    assert!(!ended.join().unwrap().success());
    assert!(!program.exists());
}
