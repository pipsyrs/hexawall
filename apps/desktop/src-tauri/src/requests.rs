//! What the user asks for outside of the window, which carries it out.

use std::path::PathBuf;
use std::sync::{Mutex, PoisonError};

use tauri::{AppHandle, Emitter, Manager};

use crate::to_wire;

pub enum Request {
    QuickScan,
    CheckUpdate,
    Scan(Vec<PathBuf>),
}

/// Requests from before the window could listen.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Early {
    pub quick_scan: bool,
    pub check_update: bool,
    pub paths: Vec<PathBuf>,
}

impl Early {
    fn add(&mut self, request: Request) {
        match request {
            Request::QuickScan => self.quick_scan = true,
            Request::CheckUpdate => self.check_update = true,
            Request::Scan(paths) => self.paths.extend(paths),
        }
    }
}

/// Holds nothing once the window listens.
pub struct Requests(Mutex<Option<Early>>);

impl Default for Requests {
    fn default() -> Self {
        Self(Mutex::new(Some(Early::default())))
    }
}

impl Requests {
    /// Gives the request back if the window can hear it.
    fn hold(&self, request: Request) -> Option<Request> {
        match &mut *self.0.lock().unwrap_or_else(PoisonError::into_inner) {
            Some(early) => {
                early.add(request);
                None
            }
            None => Some(request),
        }
    }

    /// From now on the window listens.
    pub fn take(&self) -> Early {
        let mut early = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        early.take().unwrap_or_default()
    }
}

pub fn send(app: &AppHandle, request: Request) {
    let result = match app.state::<Requests>().hold(request) {
        None => return,
        Some(Request::QuickScan) => app.emit("tray-scan", ()),
        Some(Request::CheckUpdate) => app.emit("tray-update", ()),
        Some(Request::Scan(paths)) => app.emit("open-paths", to_wire(&paths)),
    };
    if let Err(e) = result {
        eprintln!("hexawall-desktop: the window did not get a request: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn early_requests_wait_for_the_window() {
        let requests = Requests::default();
        assert!(requests.hold(Request::QuickScan).is_none());
        assert!(requests.hold(Request::Scan(vec!["/a".into()])).is_none());
        let early = requests.take();
        assert!(early.quick_scan && !early.check_update);
        assert_eq!(early.paths, [PathBuf::from("/a")]);

        assert!(requests.hold(Request::CheckUpdate).is_some());
        assert_eq!(requests.take(), Early::default());
    }
}
