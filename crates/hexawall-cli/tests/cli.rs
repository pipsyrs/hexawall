#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

/// `cargo test --workspace` also builds the worker into the same folder.
fn hexawall(args: &[&str], path: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_hexawall"))
        .arg("scan")
        .args(args)
        .arg(path)
        .output()
        .unwrap()
}

fn write_eicar(path: &Path) {
    let text = [
        r"X5O!P%@AP[4\PZX54(P^)7CC)7}$",
        "EICAR-STANDARD-ANTIVIRUS",
        "-TEST-FILE!$H+H*",
    ];
    fs::write(path, text.concat()).unwrap();
}

#[test]
fn clean_folder_exits_with_zero() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("a.txt"), "hello").unwrap();
    let output = hexawall(&["--lang", "id"], dir.path());
    let text = String::from_utf8(output.stdout).unwrap();
    assert_eq!(output.status.code(), Some(0), "{text}");
    assert!(text.contains("Tidak ada ancaman yang ditemukan."), "{text}");
}

#[test]
fn threat_exits_with_one_and_is_explained() {
    let dir = tempfile::tempdir().unwrap();
    write_eicar(&dir.path().join("eicar.com"));
    let output = hexawall(&["--lang", "id"], dir.path());
    let text = String::from_utf8(output.stdout).unwrap();
    assert_eq!(output.status.code(), Some(1), "{text}");
    assert!(
        text.contains("BERBAHAYA") && text.contains("eicar.com"),
        "{text}"
    );
}

#[test]
fn missing_path_exits_with_two() {
    let dir = tempfile::tempdir().unwrap();
    let output = hexawall(&[], &dir.path().join("missing"));
    assert_eq!(output.status.code(), Some(2));
}

#[test]
fn json_output_is_one_valid_document() {
    let dir = tempfile::tempdir().unwrap();
    write_eicar(&dir.path().join("eicar.com"));
    let output = hexawall(&["--json"], dir.path());
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["summary"]["malicious"], 1);
    assert_eq!(json["findings"][0]["verdict"], "malicious");
}

/// Runs with a data folder of its own, so the real quarantine stays untouched.
fn with_data(args: &[&str], data: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_hexawall"))
        .args(args)
        .envs(["HOME", "XDG_DATA_HOME", "LOCALAPPDATA"].map(|name| (name, data)))
        .output()
        .unwrap()
}

#[test]
fn quarantine_restore_and_delete() {
    let dir = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    let bad = dir.path().join("eicar.com");
    write_eicar(&bad);
    fs::write(dir.path().join("invoice.pdf.exe"), "x").unwrap();
    let folder = dir.path().to_str().unwrap();

    let output = with_data(&["scan", "--quarantine", folder], data.path());
    let text = String::from_utf8(output.stdout).unwrap();
    assert_eq!(output.status.code(), Some(1), "{text}");
    assert!(text.contains("moved to quarantine"), "{text}");
    assert!(!bad.exists());
    assert!(dir.path().join("invoice.pdf.exe").exists());

    let list = with_data(&["quarantine", "list"], data.path());
    let list = String::from_utf8(list.stdout).unwrap();
    assert!(list.contains("eicar.com"), "{list}");
    let id = list.split_whitespace().next().unwrap();

    let restored = with_data(&["quarantine", "restore", id], data.path());
    assert_eq!(restored.status.code(), Some(0));
    assert!(bad.exists());
    let again = with_data(&["quarantine", "restore", id], data.path());
    assert_eq!(again.status.code(), Some(2));

    let output = with_data(&["scan", "--quarantine", "--json", folder], data.path());
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let id = json["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|finding| finding["quarantined"].as_str())
        .unwrap()
        .to_owned();
    let deleted = with_data(&["quarantine", "delete", &id], data.path());
    assert_eq!(deleted.status.code(), Some(0));
    assert!(!bad.exists());
    let list = with_data(&["--lang", "id", "quarantine", "list"], data.path());
    assert_eq!(list.stdout, "Karantina kosong.\n".as_bytes());
}

#[cfg(unix)]
#[test]
fn hostile_file_names_cannot_control_the_terminal() {
    let dir = tempfile::tempdir().unwrap();
    write_eicar(&dir.path().join("a\u{1b}[2J\nBERSIH"));
    let output = hexawall(&[], dir.path());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(!text.contains('\u{1b}'));
    assert!(text.contains("\\u{1b}[2J\\u{a}BERSIH"), "{text}");
}
