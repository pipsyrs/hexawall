use std::sync::{Mutex, PoisonError};

use serde::Serialize;
use tauri::ipc::Channel;
use tauri::{AppHandle, State};
use tauri_plugin_updater::{Error, Update, UpdaterExt};

use crate::error::AppError;
use crate::scan::ScanState;

#[derive(Serialize)]
pub struct UpdateInfo {
    version: String,
    notes: Option<String>,
}

/// The update found by the last check, kept so that exactly what the user saw is installed.
#[derive(Default)]
pub struct UpdateState(Mutex<Option<Update>>);

/// Only installed packages can replace themselves, not a build from source.
pub fn can_self_update() -> bool {
    // On macOS the bundle type is reported even for a plain program.
    let is_app = !cfg!(target_os = "macos")
        || std::env::current_exe()
            .is_ok_and(|path| path.to_string_lossy().contains(".app/Contents/MacOS/"));
    is_app && tauri::utils::platform::bundle_type().is_some()
}

#[tauri::command]
pub async fn check_update(
    app: AppHandle,
    state: State<'_, UpdateState>,
) -> Result<Option<UpdateInfo>, AppError> {
    let failed = |e: Error| match e {
        Error::ReleaseNotFound => AppError::new("update_none"),
        e => AppError::with("update_check", e),
    };
    let mut builder = app.updater_builder();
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
    let found = builder
        .build()
        .map_err(failed)?
        .check()
        .await
        .map_err(failed)?;
    let info = found.as_ref().map(|update| UpdateInfo {
        version: update.version.clone(),
        notes: update.body.clone(),
    });
    *state.0.lock().unwrap_or_else(PoisonError::into_inner) = found;
    Ok(info)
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
        .0
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
        .ok_or_else(|| AppError::with("update_install", "no update was found"))?;

    let mut received = 0u64;
    let mut last = None;
    update
        .download_and_install(
            |chunk, total| {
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
        .await
        .map_err(|e| AppError::with("update_install", e))?;
    app.restart()
}
