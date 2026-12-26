use std::collections::{HashMap, HashSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use hexawall_platform::Processes;
use hexawall_scanner::without_nested;
use notify::Watcher as _;
use notify::event::{AccessKind, AccessMode, EventKind, ModifyKind};
use notify::{Config, ErrorKind, Event, EventKindMask, RecommendedWatcher, RecursiveMode};

use crate::queue::Queue;
use crate::{GuardEvent, OnEvent};

/// How often new processes are looked for.
const TICK: Duration = Duration::from_secs(1);
/// A file still being written is checked after a pause this long.
const QUIET: Duration = Duration::from_millis(700);
/// A folder needs this long until it is watched, so its contents are listed later.
const SETTLE: Duration = Duration::from_millis(250);

/// Fills the queue with changed files and started programs.
pub struct Watcher {
    watcher: RecommendedWatcher,
    folders: Vec<PathBuf>,
    watched: HashMap<PathBuf, Identity>,
    look_again: Duration,
    queue: Arc<Queue>,
    /// The system lost track of changes, so the folders are listed once.
    missed: Arc<AtomicBool>,
    on_event: OnEvent,
    in_trouble: bool,
}

impl Watcher {
    pub fn new(
        folders: Vec<PathBuf>,
        look_again: Duration,
        queue: Arc<Queue>,
        on_event: OnEvent,
    ) -> io::Result<Self> {
        let missed = Arc::new(AtomicBool::new(false));
        let handler = {
            let (queue, missed) = (Arc::clone(&queue), Arc::clone(&missed));
            move |event: notify::Result<Event>| {
                if let Ok(event) = event {
                    if event.need_rescan() {
                        missed.store(true, Ordering::Relaxed);
                    }
                    note(&queue, event);
                }
            }
        };
        let config = Config::default()
            .with_follow_symlinks(false)
            .with_event_kinds(
                EventKindMask::CREATE
                    | EventKindMask::MODIFY_DATA
                    | EventKindMask::MODIFY_NAME
                    | EventKindMask::ACCESS_CLOSE,
            );
        let watcher = RecommendedWatcher::new(handler, config).map_err(io::Error::other)?;
        Ok(Self {
            watcher,
            folders,
            watched: HashMap::new(),
            look_again,
            queue,
            missed,
            on_event,
            in_trouble: false,
        })
    }

    pub fn run(mut self, stopped: &Receiver<()>) {
        self.watch_folders(true);
        (self.on_event)(GuardEvent::Ready);
        let mut processes = Processes::new()
            .map_err(|e| (self.on_event)(GuardEvent::Trouble(e.to_string())))
            .ok();
        let mut started = move || {
            processes
                .as_mut()
                .map(Processes::started)
                .unwrap_or_default()
        };
        // Those that run already are not urgent, unlike the ones that start later.
        for program in started() {
            self.queue.changed(program, Duration::ZERO);
        }
        let mut looked = Instant::now();
        while stopped.recv_timeout(TICK) == Err(RecvTimeoutError::Timeout) {
            for program in started() {
                self.queue.started(program);
            }
            if looked.elapsed() >= self.look_again {
                self.watch_folders(false);
                looked = Instant::now();
            }
        }
    }

    /// Watches folders that are new or were replaced by another one.
    fn watch_folders(&mut self, at_start: bool) {
        let missed = self.missed.swap(false, Ordering::Relaxed);
        let existing: Vec<_> = self.folders.iter().filter_map(|f| resolve(f)).collect();
        let existing = without_nested(&existing);
        // The system drops a watch by itself when its folder is deleted.
        let active: Option<HashSet<PathBuf>> = self
            .watcher
            .watched_paths()
            .ok()
            .map(|paths| paths.into_iter().map(|watched| watched.path).collect());
        self.watched.retain(|folder, _| {
            existing.contains(folder) && active.as_ref().is_none_or(|paths| paths.contains(folder))
        });
        for folder in existing {
            let Some(identity) = identity(&folder) else {
                continue;
            };
            let is_watched = self.watched.get(&folder) == Some(&identity);
            if !is_watched {
                let _ = self.watcher.unwatch(&folder);
                match self.watcher.watch(&folder, RecursiveMode::Recursive) {
                    Ok(()) => {
                        self.watched.insert(folder.clone(), identity);
                    }
                    Err(e) if matches!(e.kind, ErrorKind::PathNotFound) => continue,
                    Err(e) => {
                        if !std::mem::replace(&mut self.in_trouble, true) {
                            (self.on_event)(GuardEvent::Trouble(e.to_string()));
                        }
                        continue;
                    }
                }
            }
            if missed || !is_watched && !at_start {
                self.queue.changed(folder, SETTLE);
            }
        }
    }
}

/// Linux and macOS report changes under the real path of a folder. On Windows
/// the resolved form looks different everywhere else, so it is not used.
fn resolve(folder: &Path) -> Option<PathBuf> {
    if cfg!(windows) {
        folder.is_dir().then(|| folder.to_owned())
    } else {
        folder.canonicalize().ok().filter(|folder| folder.is_dir())
    }
}

#[cfg(unix)]
type Identity = (u64, u64, Option<std::time::SystemTime>);
#[cfg(windows)]
type Identity = std::time::SystemTime;

/// Tells a folder from another one that later takes its place.
fn identity(folder: &Path) -> Option<Identity> {
    let metadata = folder.metadata().ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // Some file systems give a new folder the number of a deleted one.
        Some((metadata.dev(), metadata.ino(), metadata.created().ok()))
    }
    #[cfg(windows)]
    metadata.created().ok()
}

fn note(queue: &Queue, event: Event) {
    let quiet = match event.kind {
        EventKind::Access(AccessKind::Close(AccessMode::Write)) => Duration::ZERO,
        EventKind::Modify(ModifyKind::Name(_)) => SETTLE,
        EventKind::Create(_) => QUIET,
        EventKind::Modify(_) => {
            // Some systems report a folder as changed whenever a file inside changes.
            for path in event.paths {
                if !path.is_dir() {
                    queue.changed(path, QUIET);
                }
            }
            return;
        }
        _ => return,
    };
    for path in event.paths {
        queue.changed(path, quiet);
    }
}
