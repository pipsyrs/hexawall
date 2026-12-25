//! HexaWall desktop app. The window only shows things; every action goes
//! through the commands registered here.

// No console window next to the app on Windows.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod cleanup;
mod error;
mod protect;
mod quarantine;
mod scan;
mod settings;
mod store;
mod update;

use hexawall_core::WirePath;
use hexawall_platform::MINIMIZED;
use serde::Serialize;
use tauri::{AppHandle, DragDropEvent, Emitter, Manager, State, WindowEvent};
use tauri_plugin_dialog::DialogExt;

use error::AppError;
use protect::ProtectState;
use quarantine::Findings;
use scan::{ScanRecord, ScanState};
use settings::{Settings, SettingsState};
use update::UpdateState;

const VERSION: &str = include_str!("../../../../VERSION").trim_ascii();

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AppInfo {
    version: &'static str,
    can_self_update: bool,
    max_jobs: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Startup {
    info: AppInfo,
    settings: Settings,
    last_scan: Option<ScanRecord>,
    /// Files or folders given when the app was started, to scan right away.
    open_paths: Vec<WirePath>,
}

#[tauri::command]
fn startup(app: AppHandle, settings: State<'_, SettingsState>) -> Startup {
    let settings = settings.get();
    settings.apply_to_windows(&app);
    Startup {
        info: AppInfo {
            version: VERSION,
            can_self_update: update::can_self_update(),
            max_jobs: settings::max_jobs(),
        },
        settings,
        last_scan: scan::last(&app),
        open_paths: std::env::args_os()
            .skip(1)
            .filter(|argument| argument != MINIMIZED)
            .filter_map(|path| std::path::absolute(path).ok())
            .filter(|path| path.exists())
            .map(|path| WirePath::from(path.as_path()))
            .collect(),
    }
}

#[tauri::command]
fn save_settings(
    app: AppHandle,
    state: State<'_, SettingsState>,
    settings: Settings,
) -> Result<Settings, AppError> {
    let saved = state.save(&app, settings)?;
    saved.apply_to_windows(&app);
    Ok(saved)
}

/// The system dialog chooses the paths, so the window never handles raw file access.
#[tauri::command]
async fn pick_paths(app: AppHandle, folders: bool) -> Vec<WirePath> {
    let dialog = app.dialog().file();
    let picked = if folders {
        dialog.blocking_pick_folders()
    } else {
        dialog.blocking_pick_files()
    };
    picked
        .unwrap_or_default()
        .into_iter()
        .filter_map(|path| path.into_path().ok())
        .map(|path| WirePath::from(path.as_path()))
        .collect()
}

/// Created hidden, so that a minimized start does not flash on the screen.
fn show_window(app: &AppHandle) -> tauri::Result<()> {
    let minimized = std::env::args_os().any(|argument| argument == MINIMIZED);
    for window in app.webview_windows().values() {
        if minimized {
            window.minimize()?;
        }
        window.show()?;
        if minimized {
            // Some desktops ignore the request for a window they have not shown yet.
            window.minimize()?;
        }
    }
    Ok(())
}

fn main() {
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .manage(ScanState::default())
        .manage(Findings::default())
        .manage(ProtectState::default())
        .manage(UpdateState::default())
        .setup(|app| {
            let settings = SettingsState::load(app.handle());
            app.manage(settings);
            show_window(app.handle())?;
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::DragDrop(DragDropEvent::Drop { paths, .. }) = event {
                let paths: Vec<_> = paths.iter().map(|p| WirePath::from(p.as_path())).collect();
                let _ = window.emit("files-dropped", paths);
            }
        })
        .invoke_handler(tauri::generate_handler![
            startup,
            save_settings,
            pick_paths,
            scan::start_scan,
            scan::cancel_scan,
            cleanup::find_junk,
            cleanup::clean_junk,
            protect::list_protected,
            protect::protect,
            protect::protect_again,
            protect::unprotect,
            quarantine::quarantine_threats,
            quarantine::list_quarantine,
            quarantine::restore_item,
            quarantine::delete_items,
            update::check_update,
            update::install_update,
        ])
        .run(tauri::generate_context!());
    if let Err(e) = app {
        eprintln!("hexawall-desktop: {e}");
        std::process::exit(1);
    }
}
