#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use hexawall_core::{IssueKind, Limits, Verdict};
use hexawall_scanner::{ScanError, ScanEvent, ScanOptions, ScanSummary, scan};

fn options(root: &Path) -> ScanOptions {
    let worker = PathBuf::from(env!("CARGO_BIN_EXE_hexawall-worker"));
    let mut options = ScanOptions::new(worker, vec![root.to_owned()]);
    options.jobs = 2;
    options
}

fn run(options: &ScanOptions) -> (ScanSummary, Vec<ScanEvent>) {
    let mut events = Vec::new();
    let summary = scan(options, &AtomicBool::new(false), |e| events.push(e.clone())).unwrap();
    (summary, events)
}

fn eicar() -> String {
    [
        r"X5O!P%@AP[4\PZX54(P^)7CC)7}$",
        "EICAR-STANDARD-ANTIVIRUS",
        "-TEST-FILE!$H+H*",
    ]
    .concat()
}

#[test]
fn finds_malware_in_hidden_and_ignored_folders() {
    let dir = tempfile::tempdir().unwrap();
    let hidden = dir.path().join(".hidden");
    fs::create_dir(&hidden).unwrap();
    fs::write(dir.path().join(".gitignore"), "*").unwrap();
    fs::write(hidden.join(".bad"), eicar()).unwrap();
    fs::write(dir.path().join("good.txt"), "hello").unwrap();

    let (summary, events) = run(&options(dir.path()));
    assert_eq!(summary.files, 3);
    assert_eq!(summary.malicious, 1);
    assert!(events.iter().any(|e| matches!(e,
        ScanEvent::File { path, report }
            if *path == hidden.join(".bad") && report.verdict() == Verdict::Malicious)));
}

#[test]
fn excluded_folders_are_not_read() {
    let dir = tempfile::tempdir().unwrap();
    let skipped = dir.path().join("skip");
    fs::create_dir(&skipped).unwrap();
    fs::write(skipped.join("bad"), eicar()).unwrap();
    fs::write(dir.path().join("skip-not"), "hello").unwrap();

    let mut options = options(dir.path());
    options.exclusions = vec![skipped];
    let (summary, _) = run(&options);
    assert_eq!((summary.files, summary.malicious), (1, 0));
}

#[test]
fn missing_root_makes_the_scan_incomplete() {
    let dir = tempfile::tempdir().unwrap();
    let (summary, events) = run(&options(&dir.path().join("missing")));
    assert!(!summary.is_complete());
    assert!(matches!(
        events[0],
        ScanEvent::Skipped {
            kind: IssueKind::NotFound,
            ..
        }
    ));
}

#[test]
fn slow_file_times_out_and_the_scan_continues() {
    let dir = tempfile::tempdir().unwrap();
    for i in 0..4 {
        fs::write(dir.path().join(format!("{i}")), vec![0u8; 32 * 1024 * 1024]).unwrap();
    }
    let mut options = options(dir.path());
    options.file_timeout = Duration::ZERO;
    let (summary, events) = run(&options);
    assert_eq!(summary.files, 4);
    assert!(events.iter().any(|e| matches!(e,
        ScanEvent::File { report, .. } if report.issues.iter().any(|i| i.kind == IssueKind::Timeout))));
}

#[test]
fn cancelling_stops_quickly() {
    let dir = tempfile::tempdir().unwrap();
    for i in 0..3000 {
        fs::write(dir.path().join(format!("{i}")), "x").unwrap();
    }
    let cancel = AtomicBool::new(false);
    let mut cancelled_at = None;
    let summary = scan(&options(dir.path()), &cancel, |_| {
        cancel.store(true, Ordering::Relaxed);
        cancelled_at.get_or_insert_with(Instant::now);
    })
    .unwrap();
    assert!(summary.cancelled);
    assert!(!summary.is_complete());
    assert!(summary.files < 3000);
    assert!(cancelled_at.unwrap().elapsed() < Duration::from_secs(2));
}

#[test]
fn missing_worker_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let mut options = options(dir.path());
    options.worker = dir.path().join("nothing-here");
    let result = scan(&options, &AtomicBool::new(false), |_| {});
    assert!(matches!(result, Err(ScanError::Start { .. })));
}

#[test]
fn limits_reach_the_worker() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("a.gz"),
        b"\x1f\x8b\x08 looks like an archive",
    )
    .unwrap();
    let mut options = options(dir.path());
    options.limits = Limits {
        max_archive_depth: 0,
        ..Limits::default()
    };
    let (_, events) = run(&options);
    assert!(matches!(&events[0],
        ScanEvent::File { report, .. } if report.issues[0].kind == IssueKind::LimitExceeded));
}

#[cfg(unix)]
mod unix {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    /// A stand-in worker that answers the handshake, then dies on the first file.
    #[test]
    fn crash_is_blamed_on_one_file_each() {
        let dir = tempfile::tempdir().unwrap();
        let files = dir.path().join("files");
        fs::create_dir(&files).unwrap();
        fs::write(files.join("a"), "x").unwrap();
        fs::write(files.join("b"), "x").unwrap();

        let real = env!("CARGO_BIN_EXE_hexawall-worker");
        let script = dir.path().join("worker.sh");
        // Listing uses the real worker. Scanning replies "ready" and exits
        // after reading the task and the first file header. `head` would read
        // ahead on macOS and swallow the next message, so `dd` reads bytes.
        let body = format!(
            r#"#!/bin/sh
PATH=/usr/bin:/bin
dd bs=1 count=4 > "$0.$$.len"
size=$(od -An -tu4 "$0.$$.len" | tr -d ' ')
dd bs=1 count="$size" > "$0.$$.task"
if grep -q '"walk"' "$0.$$.task"; then
    cat "$0.$$.len" "$0.$$.task" | {real}
    exit
fi
msg='{{"event":"ready","protocol":1,"sandboxed":true}}'
printf "\\$(printf %o ${{#msg}})\\000\\000\\000%s" "$msg"
dd bs=1 count=4 > /dev/null
exit 1
"#
        );
        fs::write(&script, body).unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

        let mut options = options(&files);
        options.worker = script;
        options.jobs = 1;
        let (summary, events) = run(&options);
        assert_eq!((summary.files, summary.unscannable), (2, 2));
        assert!(events.iter().all(|e| matches!(e,
            ScanEvent::File { report, .. } if report.issues[0].kind == IssueKind::WorkerCrashed)));
    }

    #[test]
    fn links_are_not_followed() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("bad"), eicar()).unwrap();
        symlink(outside.path(), dir.path().join("folder")).unwrap();
        symlink(outside.path().join("bad"), dir.path().join("file")).unwrap();
        assert_eq!(run(&options(dir.path())).0.files, 0);
    }

    #[test]
    fn non_unicode_names_are_scanned() {
        use std::os::unix::ffi::OsStringExt;
        let dir = tempfile::tempdir().unwrap();
        let name = std::ffi::OsString::from_vec(b"bad\xff".to_vec());
        // macOS refuses to create such names.
        if fs::write(dir.path().join(name), eicar()).is_ok() {
            assert_eq!(run(&options(dir.path())).0.malicious, 1);
        }
    }
}
