use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hexawall_core::{Detection, FileReport, IssueKind, Verdict, WirePath};
use hexawall_platform as platform;
use hexawall_quarantine::Finding;
use hexawall_scanner::{ScanEvent, ScanOptions, ScanSummary, installed_worker, resolve_root, scan};
use serde::{Deserialize, Serialize};
use tauri::ipc::Channel;
use tauri::{AppHandle, Manager, State};

use crate::error::AppError;
use crate::guard::GuardState;
use crate::quarantine::{Findings, findings};
use crate::settings::{Settings, SettingsState};
use crate::{notify, store, window};

const LAST_SCAN_FILE: &str = "last-scan.json";
const PROGRESS_INTERVAL: Duration = Duration::from_millis(100);
/// Matches `LIST_LIMIT` in state.svelte.ts.
const LIST_LIMIT: u64 = 1000;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum ScanTarget {
    Quick,
    Full,
    Custom { paths: Vec<WirePath> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScanKind {
    Quick,
    Full,
    Custom,
}

#[derive(Debug, Clone, Serialize)]
pub struct Threat {
    id: u64,
    pub path: WirePath,
    verdict: Verdict,
    detections: Vec<Detection>,
}

impl Threat {
    pub fn new(id: u64, path: WirePath, verdict: Verdict, detections: Vec<Detection>) -> Self {
        Self {
            id,
            path,
            verdict,
            detections,
        }
    }

    pub fn id(&self) -> u64 {
        self.id
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Unchecked {
    path: Option<WirePath>,
    issue: IssueKind,
    member: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum ScanUpdate {
    Progress {
        files: u64,
        threats: u64,
        path: WirePath,
    },
    Threat {
        threat: Threat,
    },
    Unchecked {
        item: Unchecked,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanRecord {
    /// Milliseconds since 1970, as JavaScript expects.
    finished_at: u64,
    kind: ScanKind,
    pub files: u64,
    pub threats: u64,
    pub unchecked: u64,
    pub cancelled: bool,
    isolated: bool,
    duration_ms: u64,
}

impl ScanRecord {
    fn new(kind: ScanKind, summary: &ScanSummary) -> Self {
        let millis = |d: Duration| u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
        Self {
            finished_at: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, millis),
            kind,
            files: summary.files,
            threats: summary.malicious + summary.suspicious,
            unchecked: summary.unscannable + summary.skipped,
            cancelled: summary.cancelled,
            isolated: summary.sandboxed,
            duration_ms: millis(summary.duration),
        }
    }
}

/// The cancel switch of the running scan, if there is one.
#[derive(Default)]
pub struct ScanState(Mutex<Option<Arc<AtomicBool>>>);

impl ScanState {
    fn current(&self) -> std::sync::MutexGuard<'_, Option<Arc<AtomicBool>>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn begin(&self) -> Result<(Arc<AtomicBool>, Running<'_>), AppError> {
        let mut current = self.current();
        if current.is_some() {
            return Err(AppError::new("scan_running"));
        }
        let cancel = Arc::new(AtomicBool::new(false));
        *current = Some(Arc::clone(&cancel));
        Ok((cancel, Running(self)))
    }

    pub fn is_running(&self) -> bool {
        self.current().is_some()
    }
}

/// Frees the slot however the scan ends.
struct Running<'a>(&'a ScanState);

impl Drop for Running<'_> {
    fn drop(&mut self) {
        *self.0.current() = None;
    }
}

#[tauri::command]
pub async fn start_scan(
    app: AppHandle,
    state: State<'_, ScanState>,
    settings: State<'_, SettingsState>,
    target: ScanTarget,
    at_login: bool,
    on_update: Channel<ScanUpdate>,
) -> Result<ScanRecord, AppError> {
    let (cancel, _running) = state.begin()?;
    let result = scan_target(&app, cancel, settings.get(), target, on_update).await;
    // The health check after signing in always reports, other scans only when
    // the window cannot.
    if at_login || !window::is_in_use(&app) {
        match &result {
            Ok(record) => {
                let is_protected = app.state::<GuardState>().is_active();
                notify::scan_done(&app, record, is_protected);
            }
            Err(_) => notify::scan_failed(&app),
        }
    }
    result
}

async fn scan_target(
    app: &AppHandle,
    cancel: Arc<AtomicBool>,
    settings: Settings,
    target: ScanTarget,
    on_update: Channel<ScanUpdate>,
) -> Result<ScanRecord, AppError> {
    let handle = app.clone();
    let record = tauri::async_runtime::spawn_blocking(move || {
        let (kind, options) = plan(&handle, target, &settings)?;
        let findings = findings(&handle);
        findings.clear();
        let summary = run(&options, &cancel, &findings, |update| {
            let _ = on_update.send(update);
        })?;
        Ok::<_, AppError>(ScanRecord::new(kind, &summary))
    })
    .await
    .map_err(|e| AppError::with("scan_failed", e))??;

    if let Some(path) = last_scan_path(app)
        && let Err(e) = store::save(&path, &record)
    {
        eprintln!("hexawall-desktop: could not save the scan record: {e}");
    }
    Ok(record)
}

#[tauri::command]
pub fn cancel_scan(state: State<'_, ScanState>) {
    if let Some(cancel) = state.current().as_ref() {
        cancel.store(true, Ordering::Relaxed);
    }
}

pub fn last(app: &AppHandle) -> Option<ScanRecord> {
    store::load(&last_scan_path(app)?)
}

fn last_scan_path(app: &AppHandle) -> Option<PathBuf> {
    let folder = app.path().app_data_dir().ok()?;
    Some(folder.join(LAST_SCAN_FILE))
}

fn plan(
    app: &AppHandle,
    target: ScanTarget,
    settings: &Settings,
) -> Result<(ScanKind, ScanOptions), AppError> {
    let mut exclusions = settings.excluded_paths();
    let (kind, roots) = match target {
        ScanTarget::Quick => (ScanKind::Quick, quick_roots(app)),
        ScanTarget::Full => {
            exclusions.extend(platform::remote_mounts());
            (ScanKind::Full, platform::local_disks())
        }
        ScanTarget::Custom { paths } => {
            let paths = paths.iter().filter_map(WirePath::to_path_buf).collect();
            (ScanKind::Custom, paths)
        }
    };
    let roots: Vec<_> = roots
        .iter()
        // A path the user chose stays in the list even if it is gone, so that
        // the result says so.
        .filter(|root| kind == ScanKind::Custom || root.exists())
        .filter_map(|root| resolve_root(root).ok())
        .collect();
    if roots.is_empty() {
        return Err(AppError::new("nothing_to_scan"));
    }

    let worker = installed_worker().map_err(|e| AppError::with("scan_failed", e))?;
    let mut options = ScanOptions::new(worker, roots);
    options.exclusions = exclusions;
    if settings.jobs > 0 {
        options.jobs = settings.jobs;
    }
    Ok((kind, options))
}

/// Where files from outside usually land.
pub fn arrival_folders(app: &AppHandle) -> Vec<PathBuf> {
    let paths = app.path();
    // Without its own Desktop folder, Linux reports the whole home folder.
    let home = paths.home_dir().ok();
    [paths.download_dir(), paths.desktop_dir()]
        .into_iter()
        .flatten()
        .filter(|folder| Some(folder) != home.as_ref())
        .collect()
}

fn quick_roots(app: &AppHandle) -> Vec<PathBuf> {
    let mut roots = arrival_folders(app);
    if let Ok(home) = app.path().home_dir() {
        roots.extend(platform::autostart_folders(&home));
    }
    roots.extend(platform::temporary_folders());
    roots.extend(platform::running_programs());
    roots
}

fn run(
    options: &ScanOptions,
    cancel: &AtomicBool,
    findings: &Findings,
    mut send: impl FnMut(ScanUpdate),
) -> Result<ScanSummary, AppError> {
    let mut files = 0;
    let mut threats = 0;
    let mut unchecked = 0;
    let mut last_progress: Option<Instant> = None;

    scan(options, cancel, |event| match event {
        ScanEvent::File { path, report } => {
            files += 1;
            match report.verdict() {
                Verdict::Clean => {}
                Verdict::Unscannable => {
                    unchecked += 1;
                    if unchecked <= LIST_LIMIT {
                        send(unchecked_file(path.as_path().into(), report));
                    }
                }
                verdict => {
                    threats += 1;
                    if threats <= LIST_LIMIT {
                        let threat = Threat::new(
                            findings.add(Finding::new(path, report)),
                            path.as_path().into(),
                            verdict,
                            report.detections.clone(),
                        );
                        send(ScanUpdate::Threat { threat });
                    }
                }
            }
            if last_progress.is_none_or(|time| time.elapsed() >= PROGRESS_INTERVAL) {
                last_progress = Some(Instant::now());
                send(ScanUpdate::Progress {
                    files,
                    threats,
                    path: path.as_path().into(),
                });
            }
        }
        ScanEvent::Skipped { path, kind } => {
            unchecked += 1;
            if unchecked <= LIST_LIMIT {
                let item = Unchecked {
                    path: path.as_deref().map(WirePath::from),
                    issue: *kind,
                    member: None,
                };
                send(ScanUpdate::Unchecked { item });
            }
        }
    })
    .map_err(|e| AppError::with("scan_failed", e))
}

fn unchecked_file(path: WirePath, report: &FileReport) -> ScanUpdate {
    let first = report.issues.first();
    ScanUpdate::Unchecked {
        item: Unchecked {
            path: Some(path),
            issue: first.map_or(IssueKind::ReadError, |issue| issue.kind),
            member: first.and_then(|issue| issue.member.clone()),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_one_scan_runs_at_a_time() {
        let state = ScanState::default();
        let (_, running) = state.begin().unwrap();
        assert_eq!(state.begin().err(), Some(AppError::new("scan_running")));
        drop(running);
        assert!(!state.is_running());
        assert!(state.begin().is_ok());
    }

    #[test]
    fn targets_match_the_messages_sent_by_the_window() {
        let parse = |json| serde_json::from_str::<ScanTarget>(json).unwrap();
        assert_eq!(parse(r#"{"kind":"quick"}"#), ScanTarget::Quick);
        assert_eq!(
            parse(r#"{"kind":"custom","paths":["/tmp"]}"#),
            ScanTarget::Custom {
                paths: vec![WirePath::Text("/tmp".into())]
            }
        );
    }
}
