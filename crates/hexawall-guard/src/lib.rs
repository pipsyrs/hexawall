//! Real-time protection without administrator rights: checks files as they
//! arrive and programs as they start, and locks malware away.
//!
//! The operating system only tells about a file after it was written, so this
//! reacts within moments but cannot hold a program back while it is checked.
//! That needs a driver on Windows and macOS, and a root service on Linux.

mod queue;
mod watch;

use std::collections::HashMap;
use std::fs::Metadata;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Sender, channel};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

use hexawall_core::Verdict;
use hexawall_platform::{Processes, is_system_path, last_change};
use hexawall_quarantine::{Error, Finding, Item, Vault};
use hexawall_scanner::FileScanner;
use walkdir::WalkDir;

use queue::{Next, Queue};

/// How long the scan worker stays in memory without work.
const IDLE: Duration = Duration::from_secs(30);
/// A program that was just stopped may keep its file busy for a moment.
const RETRY_AFTER: Duration = Duration::from_millis(800);
const MAX_TRIES: u32 = 4;
/// The same file is not reported again within this time.
const REPORT_AGAIN: Duration = Duration::from_secs(600);
const MAX_REMEMBERED: usize = 50_000;

pub struct GuardOptions {
    pub worker: PathBuf,
    /// Watched with everything inside. Missing ones are picked up once they exist.
    pub folders: Vec<PathBuf>,
    pub exclusions: Vec<PathBuf>,
    pub vault: Vault,
    /// Treats files that only look dangerous like known malware.
    pub block_suspicious: bool,
    /// How often missing or replaced folders are looked for.
    pub look_again: Duration,
}

impl GuardOptions {
    pub fn new(worker: PathBuf, folders: Vec<PathBuf>, vault: Vault) -> Self {
        Self {
            worker,
            folders,
            exclusions: Vec::new(),
            vault,
            block_suspicious: false,
            look_again: Duration::from_secs(10),
        }
    }
}

/// A detected file and what was done about it.
#[derive(Debug)]
pub struct Caught {
    pub finding: Finding,
    /// Set once the file is in quarantine.
    pub item: Option<Item>,
    /// Why a file that should be locked away is still in place.
    pub error: Option<Error>,
    /// Processes that were running it and were ended.
    pub stopped: usize,
}

#[derive(Debug)]
pub enum GuardEvent {
    /// Every existing folder is watched from now on.
    Ready,
    Caught(Box<Caught>),
    /// Something keeps files from being checked. Sent once until it works again.
    Trouble(String),
}

/// Protects until it is dropped.
pub struct Guard {
    queue: Arc<Queue>,
    cancel: Arc<AtomicBool>,
    stop_watching: Option<Sender<()>>,
    threads: Vec<JoinHandle<()>>,
}

impl Guard {
    /// `on_event` is called from the threads of the guard.
    pub fn start(
        options: GuardOptions,
        on_event: impl Fn(GuardEvent) + Send + Sync + 'static,
    ) -> io::Result<Self> {
        let queue = Arc::new(Queue::default());
        let cancel = Arc::new(AtomicBool::new(false));
        let on_event: OnEvent = Arc::new(on_event);
        let (stop_watching, stopped) = channel();
        let watcher = watch::Watcher::new(
            options.folders,
            options.look_again,
            Arc::clone(&queue),
            Arc::clone(&on_event),
        )?;

        let mut exclusions = options.exclusions;
        exclusions.push(options.vault.folder().to_owned());
        // An empty path would be the start of every other one.
        exclusions.retain(|path| path.is_absolute());
        // Watched folders are reported without links in their path.
        let resolved: Vec<_> = exclusions.iter().filter_map(|path| resolve(path)).collect();
        exclusions.extend(resolved);
        let checker = Checker {
            scanner: FileScanner::new(options.worker),
            exclusions,
            vault: options.vault,
            block_suspicious: options.block_suspicious,
            queue: Arc::clone(&queue),
            cancel: Arc::clone(&cancel),
            on_event,
            checked: HashMap::new(),
            tries: HashMap::new(),
            reported: HashMap::new(),
            in_trouble: false,
        };
        let mut guard = Self {
            queue,
            cancel,
            stop_watching: Some(stop_watching),
            threads: Vec::new(),
        };
        // Dropping `guard` on an error stops the thread that already runs.
        for (name, work) in [
            (
                "guard-watch",
                Box::new(move || watcher.run(&stopped)) as Box<dyn FnOnce() + Send>,
            ),
            ("guard-check", Box::new(move || checker.run())),
        ] {
            let thread = thread::Builder::new().name(name.to_owned()).spawn(work)?;
            guard.threads.push(thread);
        }
        Ok(guard)
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
        self.queue.stop();
        self.stop_watching = None;
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

/// `path` without links, also if its last parts do not exist yet.
fn resolve(path: &Path) -> Option<PathBuf> {
    path.ancestors().find_map(|parent| {
        let rest = path.strip_prefix(parent).ok()?;
        Some(parent.canonicalize().ok()?.join(rest))
    })
}

type OnEvent = Arc<dyn Fn(GuardEvent) + Send + Sync>;

/// Tells two states of a file apart without reading it.
type Mark = (u64, Option<SystemTime>);

fn mark(metadata: &Metadata) -> Mark {
    (metadata.len(), last_change(metadata))
}

struct Checker {
    scanner: FileScanner,
    exclusions: Vec<PathBuf>,
    vault: Vault,
    block_suspicious: bool,
    queue: Arc<Queue>,
    cancel: Arc<AtomicBool>,
    on_event: OnEvent,
    /// Harmless files, so that a program is not read again at every start.
    checked: HashMap<PathBuf, Mark>,
    /// Failed attempts to lock a file away, and the processes ended meanwhile.
    tries: HashMap<PathBuf, (u32, usize)>,
    reported: HashMap<(PathBuf, Option<String>), Instant>,
    in_trouble: bool,
}

impl Checker {
    fn run(mut self) {
        loop {
            match self.queue.next(IDLE) {
                Next::Changed(path) => self.check(&path, false),
                Next::Started(path) => self.check(&path, true),
                Next::Idle => self.scanner.rest(),
                Next::Stopped => return,
            }
        }
    }

    fn is_excluded(&self, path: &Path) -> bool {
        self.exclusions
            .iter()
            .any(|excluded| path.starts_with(excluded))
    }

    fn check(&mut self, path: &Path, running: bool) {
        if self.is_excluded(path) {
            return;
        }
        // Many files are gone again before anyone could look at them.
        let Ok(metadata) = path.symlink_metadata() else {
            self.tries.remove(path);
            return;
        };
        if metadata.is_dir() {
            self.check_inside(path);
            return;
        }
        if !metadata.is_file() {
            return;
        }
        let mark = mark(&metadata);
        if running && self.checked.get(path) == Some(&mark) {
            return;
        }

        let report = match self.scanner.scan(path, &self.cancel) {
            Ok(Some(report)) => report,
            Ok(None) => return,
            Err(e) => {
                if !std::mem::replace(&mut self.in_trouble, true) {
                    (self.on_event)(GuardEvent::Trouble(e.to_string()));
                }
                return;
            }
        };
        self.in_trouble = false;

        let verdict = report.verdict();
        let is_dangerous = verdict >= Verdict::Suspicious
            && !report
                .sha256
                .as_deref()
                .is_some_and(|hash| self.vault.is_allowed(hash));
        if is_dangerous {
            let finding = Finding::new(path, &report);
            if verdict == Verdict::Malicious || self.block_suspicious {
                self.block(finding);
                return;
            }
            self.report(Caught {
                finding,
                item: None,
                error: None,
                stopped: 0,
            });
        }
        self.tries.remove(path);
        if self.checked.len() >= MAX_REMEMBERED {
            self.checked.clear();
        }
        self.checked.insert(path.to_owned(), mark);
    }

    /// Files in a folder that was moved here, or that were written before the
    /// folder could be watched, are not announced one by one.
    fn check_inside(&self, folder: &Path) {
        let files = WalkDir::new(folder)
            .into_iter()
            .filter_entry(|entry| !self.is_excluded(entry.path()))
            .flatten()
            .filter(|entry| entry.file_type().is_file());
        for file in files {
            if self.cancel.load(Ordering::Relaxed) {
                return;
            }
            self.queue.changed(file.into_path(), Duration::ZERO);
        }
    }

    fn block(&mut self, finding: Finding) {
        let path = finding.path.clone();
        // A false alarm must never end a part of the operating system.
        let mut stopped = if is_system_path(&path) {
            0
        } else {
            Processes::new().map_or(0, |mut processes| processes.stop(&path))
        };
        let (tries, before) = self.tries.remove(&path).unwrap_or_default();
        stopped += before;
        let (item, error) = match self.vault.quarantine(&finding) {
            Ok(item) => (Some(item), None),
            // Removed or renamed meanwhile. A new name is announced separately.
            Err(Error::Gone) if stopped == 0 => return,
            Err(e @ (Error::Gone | Error::Protected | Error::Full)) => (None, Some(e)),
            Err(_) if tries + 1 < MAX_TRIES => {
                self.tries.insert(path.clone(), (tries + 1, stopped));
                self.queue.changed(path, RETRY_AFTER);
                return;
            }
            Err(e) => (None, Some(e)),
        };
        self.report(Caught {
            finding,
            item,
            error,
            stopped,
        });
    }

    fn report(&mut self, caught: Caught) {
        self.reported
            .retain(|_, time| time.elapsed() < REPORT_AGAIN);
        let key = (caught.finding.path.clone(), caught.finding.sha256.clone());
        let is_new = self.reported.insert(key, Instant::now()).is_none();
        // What was locked away is always news, even if the same file came back.
        if is_new || caught.item.is_some() {
            (self.on_event)(GuardEvent::Caught(Box::new(caught)));
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn links_are_resolved_before_the_rest_exists() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().canonicalize().unwrap().join("real");
        std::fs::create_dir(&real).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert_eq!(resolve(&link.join("a/b")), Some(real.join("a/b")));
        assert_eq!(resolve(&link), Some(real));
    }
}
