//! Runs scan workers, survives their crashes, and collects the results.
//!
//! This crate never opens the scanned files itself.

mod location;
mod worker;

use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel, sync_channel};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use hexawall_core::{FileReport, IssueKind, Limits, Verdict, WirePath};
use hexawall_ipc::{FrameError, PROTOCOL_VERSION, WorkerEvent, WorkerTask};

pub use location::{installed_worker, resolve_root};
use worker::{Received, Worker};

/// Listed files waiting for a worker. Keeps memory flat on huge disks.
const QUEUE_SIZE: usize = 1024;
/// Keeps the list of starting points within one message, even with long paths.
const ROOTS_PER_WALK: usize = 100;
/// Even an old disk delivers this much within the usual timeout.
const SIZE_PER_TIMEOUT: u64 = 512 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum ScanError {
    #[error("could not start the scan worker {path}: {source}")]
    Start { path: PathBuf, source: io::Error },
    #[error("the scan worker stopped before it was ready")]
    NotReady,
    #[error("could not talk to the scan worker: {0}")]
    Protocol(#[from] FrameError),
}

#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub worker: PathBuf,
    pub roots: Vec<PathBuf>,
    pub exclusions: Vec<PathBuf>,
    pub limits: Limits,
    pub jobs: usize,
    /// Longest time spent on one file before its worker is replaced. Files
    /// above `SIZE_PER_TIMEOUT` get this much again for each such part.
    pub file_timeout: Duration,
}

impl ScanOptions {
    pub fn new(worker: PathBuf, roots: Vec<PathBuf>) -> Self {
        Self {
            worker,
            roots,
            exclusions: Vec::new(),
            limits: Limits::default(),
            // Each worker may use a lot of memory, so more is not always better.
            jobs: thread::available_parallelism().map_or(1, |n| n.get().min(4)),
            file_timeout: Duration::from_secs(120),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanEvent {
    File {
        path: PathBuf,
        report: FileReport,
    },
    /// A folder or file that could not be listed.
    Skipped {
        path: Option<PathBuf>,
        kind: IssueKind,
    },
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ScanSummary {
    pub files: u64,
    pub bytes: u64,
    pub malicious: u64,
    pub suspicious: u64,
    pub unscannable: u64,
    pub skipped: u64,
    pub cancelled: bool,
    pub sandboxed: bool,
    pub duration: Duration,
}

impl ScanSummary {
    pub fn is_complete(&self) -> bool {
        !self.cancelled && self.unscannable == 0 && self.skipped == 0
    }

    fn add(&mut self, event: &ScanEvent) {
        match event {
            ScanEvent::Skipped { .. } => self.skipped += 1,
            ScanEvent::File { report, .. } => {
                self.files += 1;
                self.bytes += report.size;
                match report.verdict() {
                    Verdict::Clean => {}
                    Verdict::Unscannable => self.unscannable += 1,
                    Verdict::Suspicious => self.suspicious += 1,
                    Verdict::Malicious => self.malicious += 1,
                }
            }
        }
    }
}

enum Message {
    Event(ScanEvent),
    Sandbox(bool),
    Fatal(ScanError),
}

/// Scans every root and calls `on_event` for each result, in no fixed order.
pub fn scan(
    options: &ScanOptions,
    cancel: &AtomicBool,
    mut on_event: impl FnMut(&ScanEvent),
) -> Result<ScanSummary, ScanError> {
    let started = Instant::now();
    let stop = Stop {
        user: cancel,
        internal: AtomicBool::new(false),
    };
    let mut summary = ScanSummary {
        sandboxed: true,
        ..ScanSummary::default()
    };
    let mut failure = None;

    thread::scope(|scope| {
        let (path_tx, path_rx) = sync_channel(QUEUE_SIZE);
        // Only the lanes own the receiver, so the walker stops when they do.
        let path_rx = Arc::new(Mutex::new(path_rx));
        let (tx, rx) = channel();
        let stop = &stop;

        for _ in 0..options.jobs.max(1) {
            let lane = Lane {
                options,
                stop,
                messages: tx.clone(),
                worker: None,
            };
            let paths = Arc::clone(&path_rx);
            scope.spawn(move || lane.run(&paths));
        }
        drop(path_rx);
        scope.spawn(move || {
            if let Err(e) = walk(options, stop, &path_tx, &tx) {
                let _ = tx.send(Message::Fatal(e));
            }
        });

        for message in rx {
            match message {
                Message::Event(event) => {
                    summary.add(&event);
                    on_event(&event);
                }
                Message::Sandbox(active) => summary.sandboxed &= active,
                Message::Fatal(error) => {
                    stop.internal.store(true, Ordering::Relaxed);
                    failure.get_or_insert(error);
                }
            }
        }
    });

    if let Some(error) = failure {
        return Err(error);
    }
    summary.cancelled = cancel.load(Ordering::Relaxed);
    summary.duration = started.elapsed();
    Ok(summary)
}

struct Stop<'a> {
    user: &'a AtomicBool,
    internal: AtomicBool,
}

impl Stop<'_> {
    fn requested(&self) -> bool {
        self.user.load(Ordering::Relaxed) || self.internal.load(Ordering::Relaxed)
    }
}

fn walk(
    options: &ScanOptions,
    stop: &Stop,
    paths: &std::sync::mpsc::SyncSender<PathBuf>,
    messages: &Sender<Message>,
) -> Result<(), ScanError> {
    for roots in without_nested(&options.roots).chunks(ROOTS_PER_WALK) {
        if stop.requested() {
            break;
        }
        walk_roots(roots, options, stop, paths, messages)?;
    }
    Ok(())
}

fn walk_roots(
    roots: &[PathBuf],
    options: &ScanOptions,
    stop: &Stop,
    paths: &std::sync::mpsc::SyncSender<PathBuf>,
    messages: &Sender<Message>,
) -> Result<(), ScanError> {
    let task = WorkerTask::Walk {
        protocol: PROTOCOL_VERSION,
        roots: to_wire(roots),
        exclusions: to_wire(&options.exclusions),
    };
    let Some((mut worker, sandboxed)) = Worker::start(&options.worker, &task, stop)? else {
        return Ok(());
    };
    let _ = messages.send(Message::Sandbox(sandboxed));

    loop {
        let (path, kind) = match worker.receive(None, stop) {
            Received::Event(WorkerEvent::Found { path }) => match path.to_path_buf() {
                Some(path) => {
                    if paths.send(path).is_err() {
                        return Ok(());
                    }
                    continue;
                }
                None => (None, IssueKind::ReadError),
            },
            Received::Event(WorkerEvent::WalkIssue { path, kind }) => {
                (path.and_then(|p| p.to_path_buf()), kind)
            }
            Received::Event(WorkerEvent::WalkDone) | Received::Stopped => return Ok(()),
            // The list is incomplete, so the scan must not look complete.
            Received::Event(_) | Received::Closed | Received::TimedOut => {
                (None, IssueKind::WorkerCrashed)
            }
        };
        let crashed = kind == IssueKind::WorkerCrashed;
        let _ = messages.send(Message::Event(ScanEvent::Skipped { path, kind }));
        if crashed {
            return Ok(());
        }
    }
}

fn to_wire(paths: &[PathBuf]) -> Vec<WirePath> {
    paths.iter().map(|p| WirePath::from(p.as_path())).collect()
}

/// Drops roots already covered by another root, so no file is scanned twice.
pub fn without_nested(roots: &[PathBuf]) -> Vec<PathBuf> {
    let mut sorted = roots.to_vec();
    sorted.sort();
    sorted.dedup();
    let mut kept: Vec<PathBuf> = Vec::new();
    for root in sorted {
        if !kept.iter().any(|k: &PathBuf| root.starts_with(k)) {
            kept.push(root);
        }
    }
    kept
}

/// One worker process and the files assigned to it, one at a time. If the
/// worker dies, exactly one file is to blame.
struct Lane<'a> {
    options: &'a ScanOptions,
    stop: &'a Stop<'a>,
    messages: Sender<Message>,
    worker: Option<Worker>,
}

impl Lane<'_> {
    fn run(mut self, paths: &Mutex<Receiver<PathBuf>>) {
        while !self.stop.requested() {
            let next = paths.lock().unwrap_or_else(PoisonError::into_inner).recv();
            let Ok(path) = next else { return };
            match self.scan_file(&path) {
                Ok(Some(report)) => {
                    let event = ScanEvent::File { path, report };
                    let _ = self.messages.send(Message::Event(event));
                }
                Ok(None) => return,
                Err(error) => {
                    let _ = self.messages.send(Message::Fatal(error));
                    return;
                }
            }
        }
    }

    /// Returns `None` when the scan was cancelled.
    fn scan_file(&mut self, path: &Path) -> Result<Option<FileReport>, ScanError> {
        let mut worker = match self.worker.take() {
            Some(worker) => worker,
            None => match self.start_worker()? {
                Some(worker) => worker,
                None => return Ok(None),
            },
        };
        if worker.send_file(path).is_err() {
            // It died after the previous file, so this one deserves a fresh worker.
            worker = match self.start_worker()? {
                Some(worker) => worker,
                None => return Ok(None),
            };
            worker.send_file(path)?;
        }
        let parts = hexawall_platform::stored_size(path) / SIZE_PER_TIMEOUT;
        let timeout = self
            .options
            .file_timeout
            .saturating_mul(u32::try_from(parts + 1).unwrap_or(u32::MAX));
        let failed = match worker.receive(Some(timeout), self.stop) {
            Received::Event(WorkerEvent::Report { report }) => {
                self.worker = Some(worker);
                return Ok(Some(report));
            }
            Received::Stopped => return Ok(None),
            Received::TimedOut => IssueKind::Timeout,
            Received::Event(_) | Received::Closed => IssueKind::WorkerCrashed,
        };
        Ok(Some(FileReport::failed(failed)))
    }

    fn start_worker(&self) -> Result<Option<Worker>, ScanError> {
        let task = WorkerTask::Scan {
            protocol: PROTOCOL_VERSION,
            limits: self.options.limits.clone(),
        };
        let started = Worker::start(&self.options.worker, &task, self.stop)?;
        Ok(started.map(|(worker, sandboxed)| {
            let _ = self.messages.send(Message::Sandbox(sandboxed));
            worker
        }))
    }
}

/// Scans single files as they turn up, keeping one worker ready in between.
pub struct FileScanner {
    options: ScanOptions,
    worker: Option<Worker>,
}

impl FileScanner {
    pub fn new(worker: PathBuf) -> Self {
        Self {
            options: ScanOptions::new(worker, Vec::new()),
            worker: None,
        }
    }

    /// Returns `None` when `cancel` was set meanwhile.
    pub fn scan(
        &mut self,
        path: &Path,
        cancel: &AtomicBool,
    ) -> Result<Option<FileReport>, ScanError> {
        let stop = Stop {
            user: cancel,
            internal: AtomicBool::new(false),
        };
        let (messages, _unused) = channel();
        let mut lane = Lane {
            options: &self.options,
            stop: &stop,
            messages,
            worker: self.worker.take(),
        };
        let result = lane.scan_file(path);
        self.worker = lane.worker.take();
        result
    }

    /// Frees the memory of the worker until the next file.
    pub fn rest(&mut self) {
        self.worker = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_roots_are_merged() {
        let roots = ["/a/b", "/a", "/ab", "/a", "/c/d"].map(PathBuf::from);
        let expected = ["/a", "/ab", "/c/d"].map(PathBuf::from);
        assert_eq!(without_nested(&roots), expected);
    }
}
