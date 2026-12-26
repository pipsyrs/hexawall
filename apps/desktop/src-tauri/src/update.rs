use std::future::Future;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use serde::Serialize;
use tauri::ipc::Channel;
use tauri::{AppHandle, Emitter, Manager, State};
use tauri_plugin_updater::{Error, Update, UpdaterExt};

use crate::error::AppError;
use crate::scan::ScanState;
use crate::settings::SettingsState;
use crate::{notify, window};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Longest silence of the server, also in the middle of a download.
const READ_TIMEOUT: Duration = Duration::from_secs(30);
/// Many home networks drop single requests, so one failure means little.
const KEEP_TRYING: Duration = Duration::from_secs(25);
const LONGEST_PAUSE: Duration = Duration::from_secs(3);

const FIRST_CHECK: Duration = Duration::from_secs(5);
const CHECK_EVERY: Duration = Duration::from_secs(6 * 60 * 60);
/// How often the background check looks at the clock, which goes on while the
/// computer sleeps.
const LOOK_EVERY: Duration = Duration::from_secs(5 * 60);

#[derive(Debug, Clone, Serialize)]
pub struct UpdateInfo {
    version: String,
    notes: Option<String>,
}

/// The update found by the last check, kept so that exactly what the user saw is installed.
#[derive(Default)]
pub struct UpdateState(Mutex<Option<Update>>);

impl UpdateState {
    fn lock(&self) -> MutexGuard<'_, Option<Update>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn info(&self) -> Option<UpdateInfo> {
        self.lock().as_ref().map(|update| UpdateInfo {
            version: update.version.clone(),
            notes: update.body.clone(),
        })
    }
}

/// Only installed packages can replace themselves, not a build from source.
pub fn can_self_update() -> bool {
    // On macOS the bundle type is reported even for a plain program.
    let is_app = !cfg!(target_os = "macos")
        || std::env::current_exe()
            .is_ok_and(|path| path.to_string_lossy().contains(".app/Contents/MacOS/"));
    is_app && tauri::utils::platform::bundle_type().is_some()
}

/// The connection failed, which says nothing about the update itself.
fn is_connection_problem(error: &Error) -> bool {
    matches!(error, Error::Reqwest(e) if !e.is_builder() && !e.is_status() && !e.is_decode())
}

/// The innermost reason, such as a failed name lookup. The outer ones only
/// repeat the address.
fn reason(error: &Error) -> String {
    let mut reason: &dyn std::error::Error = error;
    while let Some(source) = reason.source() {
        reason = source;
    }
    reason.to_string()
}

fn app_error(code: &'static str, error: &Error) -> AppError {
    match error {
        Error::ReleaseNotFound => AppError::new("update_none"),
        e if is_connection_problem(e) => AppError::with("update_offline", reason(e)),
        e => AppError::with(code, reason(e)),
    }
}

/// Repeats `attempt` while the connection is the problem and time is left.
async fn persistently<T, F: Future<Output = Result<T, Error>>>(
    keep_trying: Duration,
    mut attempt: impl FnMut() -> F,
) -> Result<T, Error> {
    let started = Instant::now();
    let mut pause = Duration::from_millis(500);
    loop {
        match attempt().await {
            Err(e) if is_connection_problem(&e) && started.elapsed() + pause < keep_trying => {
                eprintln!("hexawall-desktop: trying again: {}", reason(&e));
                tokio::time::sleep(pause).await;
                pause = (pause * 2).min(LONGEST_PAUSE);
            }
            result => return result,
        }
    }
}

async fn find(app: &AppHandle) -> Result<Option<UpdateInfo>, AppError> {
    let failed = |e: Error| app_error("update_check", &e);
    let mut builder = app.updater_builder().configure_client(|client| {
        client
            .connect_timeout(CONNECT_TIMEOUT)
            .read_timeout(READ_TIMEOUT)
    });
    // Linux releases are listed per package type, which a build from source does not have.
    if cfg!(target_os = "linux") && !can_self_update() {
        builder = builder.target(format!("linux-{}-deb", std::env::consts::ARCH));
    }
    // Lets a test server stand in for GitHub. Signatures are still required.
    #[cfg(debug_assertions)]
    let builder = match std::env::var("HEXAWALL_UPDATE_URL").map(|url| url.parse()) {
        Ok(Ok(url)) => builder.endpoints(vec![url]).map_err(failed)?,
        _ => builder,
    };
    let updater = builder.build().map_err(failed)?;
    let found = persistently(KEEP_TRYING, || updater.check())
        .await
        .map_err(failed)?;
    let state = app.state::<UpdateState>();
    *state.lock() = found;
    Ok(state.info())
}

#[tauri::command]
pub async fn check_update(app: AppHandle) -> Result<Option<UpdateInfo>, AppError> {
    find(&app).await
}

/// Checks soon after the start and then a few times a day, if the user allows
/// it, and tells about each new version once.
pub fn watch(app: &AppHandle) {
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        let mut checked: Option<SystemTime> = None;
        let mut announced = None;
        let mut pause = FIRST_CHECK;
        loop {
            tokio::time::sleep(pause).await;
            pause = LOOK_EVERY;
            // A clock that was set back counts as due.
            let is_due = checked
                .is_none_or(|time| time.elapsed().map_or(true, |passed| passed >= CHECK_EVERY));
            if !is_due || !app.state::<SettingsState>().get().check_updates {
                continue;
            }
            match find(&app).await {
                Ok(found) => {
                    checked = Some(SystemTime::now());
                    let Some(update) = found else { continue };
                    if announced.as_ref() == Some(&update.version) {
                        continue;
                    }
                    announced = Some(update.version.clone());
                    if !window::is_in_use(&app) {
                        notify::update_found(&app, &update.version);
                    }
                    let _ = app.emit("update-found", update);
                }
                // Tried again at the next look, without bothering the user.
                Err(e) => eprintln!("hexawall-desktop: update check: {}", e.detail),
            }
        }
    });
}

/// Downloads, verifies the signature, installs, and restarts.
#[tauri::command]
pub async fn install_update(
    app: AppHandle,
    state: State<'_, UpdateState>,
    scans: State<'_, ScanState>,
    on_progress: Channel<Option<u64>>,
) -> Result<(), AppError> {
    if scans.is_running() {
        return Err(AppError::new("scan_running"));
    }
    if !can_self_update() {
        return Err(AppError::with("update_install", "not an installed package"));
    }
    let update = state
        .lock()
        .clone()
        .ok_or_else(|| AppError::with("update_install", "no update was found"))?;

    let failed = |e: Error| app_error("update_install", &e);
    let package = persistently(KEEP_TRYING, || {
        let mut received = 0u64;
        let mut last = None;
        let on_progress = &on_progress;
        let _ = on_progress.send(None);
        update.download(
            move |chunk, total| {
                received += chunk as u64;
                let percent = total
                    .filter(|total| *total > 0)
                    .map(|total| (received * 100 / total).min(100));
                if percent != last {
                    last = percent;
                    let _ = on_progress.send(percent);
                }
            },
            || {},
        )
    })
    .await
    .map_err(failed)?;
    update.install(package).map_err(failed)?;
    app.restart()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    // The updater still uses this provider, so the test does too.
    #[allow(deprecated)]
    fn only_a_missing_connection_is_tried_again() {
        // The updater does the same before its first request.
        let _ = rustls::crypto::ring::default_provider().install_default();
        // Hangs up on everyone, which fails faster on Windows than a closed port.
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", server.local_addr().unwrap());
        std::thread::spawn(move || server.incoming().for_each(drop));
        let unreachable =
            || async { Err::<(), _>(Error::from(reqwest::get(&url).await.unwrap_err())) };
        tauri::async_runtime::block_on(async {
            let mut attempts = 0;
            let result = persistently(Duration::from_secs(2), || {
                attempts += 1;
                unreachable()
            })
            .await;
            let error = app_error("update_check", &result.unwrap_err());
            assert_eq!(error.code, "update_offline");
            assert!(!error.detail.contains("http"), "{}", error.detail);
            assert!(attempts > 1);

            attempts = 0;
            let result = persistently(Duration::from_secs(2), || {
                attempts += 1;
                async { Err::<(), _>(Error::ReleaseNotFound) }
            })
            .await;
            assert_eq!(attempts, 1);
            let error = app_error("update_check", &result.unwrap_err());
            assert_eq!(error.code, "update_none");

            attempts = 0;
            let result = persistently(Duration::from_secs(5), || {
                attempts += 1;
                let works = attempts == 3;
                async move { if works { Ok(()) } else { unreachable().await } }
            })
            .await;
            assert!(result.is_ok());
        });
    }
}
