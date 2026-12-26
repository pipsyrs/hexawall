use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// More than this waits only when something writes faster than files can be
/// read. Programs are still checked when they start.
const MAX_WAITING: usize = 50_000;

#[derive(Debug, PartialEq, Eq)]
pub enum Next {
    /// A file that was written, or a folder that was put in place.
    Changed(PathBuf),
    /// A program that is already running.
    Started(PathBuf),
    /// Nothing happened for a while.
    Idle,
    Stopped,
}

/// Paths to check. A path that changes again while it waits is checked once.
#[derive(Default)]
pub struct Queue {
    pending: Mutex<Pending>,
    wake: Condvar,
}

#[derive(Default)]
struct Pending {
    started: VecDeque<PathBuf>,
    listed: HashSet<PathBuf>,
    due: HashMap<PathBuf, Instant>,
    order: BTreeSet<(Instant, PathBuf)>,
    stopped: bool,
}

impl Queue {
    fn lock(&self) -> MutexGuard<'_, Pending> {
        self.pending.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Checks `path` once nothing else happened to it for `quiet`.
    pub fn changed(&self, path: PathBuf, quiet: Duration) {
        let mut pending = self.lock();
        let due = Instant::now() + quiet;
        if let Some(old) = pending.due.remove(&path) {
            pending.order.remove(&(old, path.clone()));
        } else if pending.due.len() >= MAX_WAITING {
            return;
        }
        pending.due.insert(path.clone(), due);
        pending.order.insert((due, path));
        drop(pending);
        self.wake.notify_one();
    }

    /// Checked before anything else.
    pub fn started(&self, path: PathBuf) {
        let mut pending = self.lock();
        if pending.listed.insert(path.clone()) {
            pending.started.push_back(path);
        }
        drop(pending);
        self.wake.notify_one();
    }

    pub fn stop(&self) {
        self.lock().stopped = true;
        self.wake.notify_all();
    }

    pub fn next(&self, idle: Duration) -> Next {
        let deadline = Instant::now() + idle;
        let mut pending = self.lock();
        loop {
            if pending.stopped {
                return Next::Stopped;
            }
            if let Some(path) = pending.started.pop_front() {
                pending.listed.remove(&path);
                return Next::Started(path);
            }
            let now = Instant::now();
            let due = pending.order.first().map(|(due, _)| *due);
            if due.is_some_and(|due| due <= now)
                && let Some((_, path)) = pending.order.pop_first()
            {
                pending.due.remove(&path);
                return Next::Changed(path);
            }
            if deadline <= now {
                return Next::Idle;
            }
            let until = due.map_or(deadline, |due| due.min(deadline));
            pending = self
                .wake
                .wait_timeout(pending, until - now)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SOON: Duration = Duration::from_millis(40);
    const LONG: Duration = Duration::from_secs(5);

    #[test]
    fn repeated_changes_are_checked_once_after_they_end() {
        let queue = Queue::default();
        let started = Instant::now();
        queue.changed("/a".into(), Duration::ZERO);
        queue.changed("/a".into(), SOON);
        assert_eq!(queue.next(LONG), Next::Changed("/a".into()));
        assert!(started.elapsed() >= SOON);
        assert_eq!(queue.next(Duration::ZERO), Next::Idle);
    }

    #[test]
    fn running_programs_come_first() {
        let queue = Queue::default();
        queue.changed("/a".into(), Duration::ZERO);
        queue.started("/b".into());
        queue.started("/b".into());
        assert_eq!(queue.next(LONG), Next::Started("/b".into()));
        assert_eq!(queue.next(LONG), Next::Changed("/a".into()));
        queue.stop();
        assert_eq!(queue.next(LONG), Next::Stopped);
    }
}
