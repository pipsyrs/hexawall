//! Reads untrusted files on behalf of HexaWall, with as few rights as possible.
//!
//! The first message selects a single task: listing files or scanning them.
//! It talks only through standard input and output.

use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use hexawall_core::{FileReport, IssueKind, Limits, WirePath};
use hexawall_engine::Engine;
use hexawall_ipc::{PROTOCOL_VERSION, ScanFile, WorkerEvent, WorkerTask, read_frame, write_frame};
use hexawall_platform::{is_virtual_directory, open_for_scan, restrict_current_process};
use walkdir::WalkDir;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

/// Batches listed paths so large folders do not need one write per file.
const FLUSH_EVERY: usize = 64;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("hexawall-worker: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<()> {
    let sandboxed = restrict_current_process()?;
    let mut input = io::stdin().lock();
    let mut output = BufWriter::new(io::stdout().lock());

    let Some(task) = read_frame::<WorkerTask>(&mut input)? else {
        return Ok(());
    };
    match task {
        WorkerTask::Walk {
            protocol,
            roots,
            exclusions,
        } => {
            check_protocol(protocol)?;
            send_ready(&mut output, sandboxed)?;
            walk(&mut output, &decode(&roots)?, &decode(&exclusions)?)
        }
        WorkerTask::Scan { protocol, limits } => {
            check_protocol(protocol)?;
            scan(&mut input, &mut output, limits, sandboxed)
        }
    }
}

fn check_protocol(version: u32) -> Result<()> {
    if version == PROTOCOL_VERSION {
        Ok(())
    } else {
        Err(format!("unsupported protocol version {version}").into())
    }
}

fn decode(paths: &[WirePath]) -> Result<Vec<PathBuf>> {
    paths
        .iter()
        .map(|p| p.to_path_buf().ok_or_else(|| "undecodable path".into()))
        .collect()
}

fn send(output: &mut impl Write, event: &WorkerEvent) -> Result<()> {
    write_frame(output, event)?;
    output.flush()?;
    Ok(())
}

fn send_ready(output: &mut impl Write, sandboxed: bool) -> Result<()> {
    let ready = WorkerEvent::Ready {
        protocol: PROTOCOL_VERSION,
        sandboxed,
    };
    send(output, &ready)
}

fn walk(output: &mut impl Write, roots: &[PathBuf], exclusions: &[PathBuf]) -> Result<()> {
    let is_skipped = |path: &Path| {
        is_virtual_directory(path) || exclusions.iter().any(|excluded| path == excluded)
    };
    let mut pending = 0;
    for root in roots {
        let entries = WalkDir::new(root)
            .into_iter()
            .filter_entry(|e| !is_skipped(e.path()));
        for entry in entries {
            let event = match entry {
                Ok(entry) if entry.file_type().is_file() => WorkerEvent::Found {
                    path: entry.path().into(),
                },
                Ok(_) => continue,
                Err(e) => WorkerEvent::WalkIssue {
                    path: e.path().map(WirePath::from),
                    kind: e.io_error().map_or(IssueKind::ReadError, issue_kind),
                },
            };
            write_frame(output, &event)?;
            pending += 1;
            if pending == FLUSH_EVERY {
                output.flush()?;
                pending = 0;
            }
        }
    }
    send(output, &WorkerEvent::WalkDone)
}

fn scan(
    input: &mut impl io::Read,
    output: &mut impl Write,
    limits: Limits,
    sandboxed: bool,
) -> Result<()> {
    let engine = Engine::builtin()?;
    let mut session = engine.session(limits);
    send_ready(output, sandboxed)?;

    while let Some(ScanFile { path }) = read_frame(input)? {
        let path = path.to_path_buf().ok_or("undecodable path")?;
        let report = match open_for_scan(&path) {
            Ok(mut file) => {
                let name = path.file_name().unwrap_or_default().to_string_lossy();
                session.scan_file(&name, &mut file)
            }
            Err(e) => FileReport::failed(issue_kind(&e)),
        };
        send(output, &WorkerEvent::Report { report })?;
    }
    Ok(())
}

fn issue_kind(error: &io::Error) -> IssueKind {
    match error.kind() {
        io::ErrorKind::PermissionDenied => IssueKind::AccessDenied,
        io::ErrorKind::NotFound => IssueKind::NotFound,
        _ => IssueKind::ReadError,
    }
}
