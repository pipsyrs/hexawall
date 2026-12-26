//! Real-time protection, as the app starts, stops, and reports it.

use std::sync::mpsc::{Receiver, channel};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use hexawall_core::{Verdict, WirePath, escape_untrusted};
use hexawall_guard::{Caught, Guard, GuardEvent, GuardOptions};
use hexawall_platform as platform;
use hexawall_quarantine::{ItemId, Vault};
use hexawall_scanner::installed_worker;
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager};

use crate::error::AppError;
use crate::notify;
use crate::quarantine::findings;
use crate::scan::{Threat, arrival_folders};
use crate::settings::Settings;

/// Files unpacked together are reported together.
const COLLECT: Duration = Duration::from_millis(800);
/// Matches `LIST_LIMIT` in state.svelte.ts.
const MAX_ROWS: usize = 1000;

/// A detection as the window lists it.
#[derive(Debug, Clone, Serialize)]
pub struct Row {
    #[serde(flatten)]
    threat: Threat,
    item: Option<ItemId>,
    problem: Option<AppError>,
    /// Processes that were ended.
    stopped: usize,
}

impl Row {
    pub fn is_blocked(&self) -> bool {
        self.item.is_some()
    }

    /// Safe to show in a desktop message, which may read some characters as markup.
    pub fn file_name(&self) -> String {
        let path = self.threat.path.to_path_buf().unwrap_or_default();
        plain(&path.file_name().unwrap_or_default().to_string_lossy())
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum Message {
    State { active: bool },
    Caught { rows: Vec<Row> },
    Trouble { detail: String },
}

#[derive(Default)]
pub struct GuardState {
    guard: Mutex<Option<Guard>>,
    reported: Mutex<Reported>,
}

/// What a window that opens later still has to know.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Reported {
    active: bool,
    rows: Vec<Row>,
    trouble: Option<String>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl GuardState {
    pub fn reported(&self) -> Reported {
        lock(&self.reported).clone()
    }

    pub fn is_active(&self) -> bool {
        lock(&self.reported).active
    }
}

/// Starts, restarts, or stops the protection as the settings ask for. Waits for
/// threads that talk to the window, so this must not run on the main thread.
pub fn apply(app: &AppHandle, settings: &Settings) -> Result<(), AppError> {
    let state = app.state::<GuardState>();
    let mut guard = lock(&state.guard);
    // The old one goes first, so that two never handle the same file.
    *guard = None;
    {
        let mut reported = lock(&state.reported);
        reported.active = false;
        reported.trouble = None;
    }
    if settings.realtime {
        let failed = |e: String| AppError::with("realtime_failed", e);
        let worker = installed_worker().map_err(|e| failed(e.to_string()))?;
        let vault = Vault::of_user().map_err(|e| failed(e.to_string()))?;
        let mut options = GuardOptions::new(worker, folders(app), vault);
        options.exclusions = settings.excluded_paths();
        options.block_suspicious = settings.block_suspicious;

        let (events, received) = channel();
        let handle = app.clone();
        std::thread::spawn(move || report(&handle, &received));
        let started = Guard::start(options, move |event| {
            let _ = events.send(event);
        });
        *guard = Some(started.map_err(|e| failed(e.to_string()))?);
        lock(&state.reported).active = true;
    }
    let active = settings.realtime;
    let _ = app.emit("guard", Message::State { active });
    Ok(())
}

/// For the start of the app, where nobody waits for an answer.
pub fn apply_at_start(app: &AppHandle, settings: Settings) {
    let app = app.clone();
    std::thread::spawn(move || {
        if let Err(e) = apply(&app, &settings) {
            trouble(&app, e.detail);
        }
    });
}

fn trouble(app: &AppHandle, detail: String) {
    eprintln!("hexawall-desktop: real-time protection: {detail}");
    lock(&app.state::<GuardState>().reported).trouble = Some(detail.clone());
    let _ = app.emit("guard", Message::Trouble { detail });
    notify::protection_trouble(app);
}

/// Where downloads arrive, and where programs are installed and unpacked.
fn folders(app: &AppHandle) -> Vec<std::path::PathBuf> {
    let mut folders = arrival_folders(app);
    if let Ok(home) = app.path().home_dir() {
        folders.extend(platform::autostart_folders(&home));
        folders.extend(platform::program_folders(&home));
    }
    folders.extend(platform::temporary_folders());
    folders
}

/// Ends when the guard that sends the events is gone.
fn report(app: &AppHandle, events: &Receiver<GuardEvent>) {
    while let Ok(first) = events.recv() {
        let mut rows = Vec::new();
        let mut problem = None;
        if !matches!(first, GuardEvent::Ready) {
            std::thread::sleep(COLLECT);
        }
        for event in std::iter::once(first).chain(events.try_iter()) {
            match event {
                GuardEvent::Ready => {}
                GuardEvent::Caught(caught) => rows.push(row(app, *caught)),
                GuardEvent::Trouble(detail) => problem = Some(detail),
            }
        }

        let state = app.state::<GuardState>();
        if !rows.is_empty() {
            {
                let mut reported = lock(&state.reported);
                reported.rows.extend(rows.iter().cloned());
                let extra = reported.rows.len().saturating_sub(MAX_ROWS);
                for row in reported.rows.drain(..extra) {
                    findings(app).forget(row.threat.id());
                }
            }
            let _ = app.emit("guard", Message::Caught { rows: rows.clone() });
            notify::caught(app, &rows);
        }
        if let Some(detail) = problem {
            trouble(app, detail);
        }
    }
}

fn row(app: &AppHandle, caught: Caught) -> Row {
    let Caught {
        finding,
        item,
        error,
        stopped,
    } = caught;
    debug_assert!(finding.verdict >= Verdict::Suspicious);
    let path = WirePath::from(finding.path.as_path());
    let (verdict, detections) = (finding.verdict, finding.detections.clone());
    Row {
        threat: Threat::new(findings(app).keep(finding), path, verdict, detections),
        item: item.map(|item| item.id),
        problem: error.map(AppError::from),
        stopped,
    }
}

const LONGEST_NAME: usize = 60;

fn plain(name: &str) -> String {
    let mut text: String = escape_untrusted(name)
        .chars()
        .map(|c| match c {
            '<' => '\u{2039}',
            '>' => '\u{203a}',
            '&' => '+',
            c => c,
        })
        .collect();
    if let Some((end, _)) = text.char_indices().nth(LONGEST_NAME) {
        text.truncate(end);
        text.push('\u{2026}');
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_cannot_format_a_message() {
        assert_eq!(plain("a.exe"), "a.exe");
        assert_eq!(plain("<b>&\u{202e}"), "\u{2039}b\u{203a}+\\u{202e}");
        assert_eq!(
            plain(&"\u{e9}".repeat(200)).chars().count(),
            LONGEST_NAME + 1
        );
    }
}
