use std::io::BufReader;
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, sync_channel};
use std::thread;
use std::time::{Duration, Instant};

use hexawall_ipc::{
    FrameError, PROTOCOL_VERSION, ScanFile, WorkerEvent, WorkerTask, read_frame, write_frame,
};
use hexawall_platform::WorkerGuard;

use crate::{ScanError, Stop};

const START_TIMEOUT: Duration = Duration::from_secs(60);
/// How often a waiting thread checks whether the scan was cancelled.
const POLL: Duration = Duration::from_millis(100);

pub enum Received {
    Event(WorkerEvent),
    Closed,
    TimedOut,
    Stopped,
}

pub struct Worker {
    child: Child,
    input: ChildStdin,
    events: Receiver<WorkerEvent>,
    _guard: WorkerGuard,
}

impl Worker {
    /// Returns `None` when the scan was cancelled while starting.
    pub fn start(
        program: &Path,
        task: &WorkerTask,
        stop: &Stop,
    ) -> Result<Option<(Self, bool)>, ScanError> {
        let failed = |source| ScanError::Start {
            path: program.to_owned(),
            source,
        };
        let mut command = Command::new(program);
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            // Variables such as LD_PRELOAD must not reach the worker.
            .env_clear();
        if let Some(root) = std::env::var_os("SystemRoot").filter(|_| cfg!(windows)) {
            command.env("SystemRoot", root);
        }
        let mut child = command.spawn().map_err(failed)?;

        let guard = WorkerGuard::attach(&child);
        let (guard, input, output) = match (guard, child.stdin.take(), child.stdout.take()) {
            (Ok(guard), Some(input), Some(output)) => (guard, input, output),
            (guard, ..) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(guard.err().map_or(ScanError::NotReady, failed));
            }
        };

        // A separate thread reads events so that waiting can time out.
        let (tx, events) = sync_channel(256);
        thread::spawn(move || {
            let mut output = BufReader::new(output);
            while let Ok(Some(event)) = read_frame(&mut output) {
                if tx.send(event).is_err() {
                    break;
                }
            }
        });

        let mut worker = Self {
            child,
            input,
            events,
            _guard: guard,
        };
        write_frame(&mut worker.input, task).map_err(|_| ScanError::NotReady)?;
        match worker.receive(Some(START_TIMEOUT), stop) {
            Received::Event(WorkerEvent::Ready {
                protocol: PROTOCOL_VERSION,
                sandboxed,
            }) => Ok(Some((worker, sandboxed))),
            Received::Stopped => Ok(None),
            _ => Err(ScanError::NotReady),
        }
    }

    pub fn send_file(&mut self, path: &Path) -> Result<(), FrameError> {
        write_frame(&mut self.input, &ScanFile { path: path.into() })
    }

    pub fn receive(&mut self, timeout: Option<Duration>, stop: &Stop) -> Received {
        let started = Instant::now();
        loop {
            let wait = timeout.map_or(POLL, |t| POLL.min(t.saturating_sub(started.elapsed())));
            match self.events.recv_timeout(wait) {
                Ok(event) => return Received::Event(event),
                Err(RecvTimeoutError::Disconnected) => return Received::Closed,
                Err(RecvTimeoutError::Timeout) => {}
            }
            if stop.requested() {
                return Received::Stopped;
            }
            if timeout.is_some_and(|t| started.elapsed() >= t) {
                return Received::TimedOut;
            }
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
