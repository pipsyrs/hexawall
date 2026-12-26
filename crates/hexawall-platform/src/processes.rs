//! Programs that are running right now.

use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

const STOP_TIMEOUT: Duration = Duration::from_secs(3);

/// Follows which programs start. Only sees those the current user may inspect.
pub struct Processes {
    system: System,
    known: HashMap<Pid, (u64, PathBuf)>,
}

impl Processes {
    pub fn new() -> io::Result<Self> {
        Ok(Self {
            system: System::new().map_err(io::Error::other)?,
            known: HashMap::new(),
        })
    }

    /// Program files of processes that are new since the last call, or that
    /// turned into another program.
    pub fn started(&mut self) -> Vec<PathBuf> {
        self.refresh();
        let mut started = Vec::new();
        let mut known = HashMap::with_capacity(self.known.len());
        for (pid, process) in self.system.processes() {
            // Windows gives an empty path for programs that may not be inspected.
            let Some(program) = process.exe().filter(|path| path.is_absolute()) else {
                continue;
            };
            let entry = match self.known.remove(pid) {
                Some(entry) if entry.0 == process.start_time() && entry.1 == program => entry,
                _ => {
                    started.push(program.to_owned());
                    (process.start_time(), program.to_owned())
                }
            };
            known.insert(*pid, entry);
        }
        self.known = known;
        started.sort();
        started.dedup();
        started
    }

    /// Ends every process that runs `program` and waits until they are gone.
    /// Returns how many there were.
    pub fn stop(&mut self, program: &Path) -> usize {
        let own = std::process::id();
        let mut stopped = 0;
        let started = Instant::now();
        loop {
            self.refresh();
            let running: Vec<_> = self
                .system
                .processes()
                .iter()
                .filter(|(pid, process)| pid.as_u32() != own && process.exe() == Some(program))
                .map(|(_, process)| process)
                .collect();
            stopped = stopped.max(running.len());
            if running.is_empty() || started.elapsed() > STOP_TIMEOUT {
                return stopped - running.len();
            }
            for process in running {
                process.kill();
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn refresh(&mut self) {
        self.system.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            // A process can become another program at any time, so its path is read again.
            ProcessRefreshKind::nothing()
                .without_tasks()
                .with_exe(UpdateKind::Always),
        );
    }
}

/// Program files of running processes that the current user may inspect.
pub fn running_programs() -> Vec<PathBuf> {
    Processes::new().map_or_else(|_| Vec::new(), |mut processes| processes.started())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn running_programs_include_this_test() {
        let this = std::env::current_exe().unwrap().canonicalize().unwrap();
        let programs = running_programs();
        assert!(programs.iter().all(|path| path.is_absolute()));
        let found = programs
            .iter()
            .any(|path| path.canonicalize().is_ok_and(|path| path == this));
        assert!(found);
    }

    #[cfg(unix)]
    #[test]
    fn a_new_program_is_seen_once_and_can_be_stopped() {
        let dir = tempfile::tempdir().unwrap();
        let program = dir.path().canonicalize().unwrap().join("sleeper");
        std::fs::copy("/bin/sleep", &program).unwrap();

        let mut processes = Processes::new().unwrap();
        processes.started();
        let mut child = std::process::Command::new(&program)
            .arg("60")
            .spawn()
            .unwrap();
        assert!(processes.started().contains(&program));
        assert!(!processes.started().contains(&program));

        // Collects the process, which would stay listed as finished otherwise.
        let waiter = std::thread::spawn(move || child.wait().unwrap());
        assert_eq!(processes.stop(&program), 1);
        assert!(!waiter.join().unwrap().success());
        assert_eq!(processes.stop(&program), 0);
    }
}
