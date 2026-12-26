//! HexaWall desktop app. The window only shows things; every action goes
//! through the commands registered here.

// No console window next to the app on Windows.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod cleanup;
mod error;
mod guard;
mod launch;
mod notify;
mod protect;
mod quarantine;
mod requests;
mod scan;
mod settings;
mod store;
mod text;
mod tray;
mod update;
mod window;

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use hexawall_core::WirePath;
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, DragDropEvent, Manager, State, WindowEvent};
use tauri_plugin_dialog::DialogExt;
use tauri_plugin_opener::OpenerExt;

use error::{AppError, in_background};
use guard::{GuardState, Reported};
use launch::Launch;
use protect::ProtectState;
use quarantine::Findings;
use requests::{Request, Requests};
use scan::{ScanRecord, ScanState};
use settings::{Settings, SettingsState};
use tray::TrayState;
use update::{UpdateInfo, UpdateState};
use window::Explained;

const VERSION: &str = include_str!("../../../../VERSION").trim_ascii();
/// Remembers which version ran last, to tell the user after an update.
const VERSION_FILE: &str = "version.json";
const HOMEPAGE: &str = env!("CARGO_PKG_REPOSITORY");

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AppInfo {
    version: &'static str,
    can_self_update: bool,
    max_jobs: usize,
    can_minimize_to_tray: bool,
    homepage: &'static str,
    system: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Startup {
    info: AppInfo,
    settings: Settings,
    last_scan: Option<ScanRecord>,
    guard: Reported,
    /// Found before the window was ready to hear about it.
    update: Option<UpdateInfo>,
    /// This is the first start of a newer version.
    updated: bool,
    /// Files or folders given when the app was started, to scan right away.
    open_paths: Vec<WirePath>,
    /// The health check after signing in is due.
    scan_now: bool,
    /// Asked for in the tray menu before the window could listen.
    quick_scan: bool,
    check_update: bool,
}

/// What the first window has to do. A window that loads again starts empty.
struct FirstStart {
    launch: Launch,
    updated: bool,
    is_done: AtomicBool,
}

#[tauri::command]
fn startup(
    app: AppHandle,
    settings: State<'_, SettingsState>,
    first: State<'_, FirstStart>,
    requests: State<'_, Requests>,
) -> Startup {
    let mut early = requests.take();
    let settings = settings.get();
    settings.apply_to_windows(&app);
    let is_first = !first.is_done.swap(true, Ordering::Relaxed);
    if is_first {
        early.paths.extend_from_slice(&first.launch.paths);
    }
    Startup {
        info: AppInfo {
            version: VERSION,
            can_self_update: update::can_self_update(),
            max_jobs: settings::max_jobs(),
            can_minimize_to_tray: window::knows_when_minimized(),
            homepage: HOMEPAGE,
            system: format!("{} {}", std::env::consts::OS, std::env::consts::ARCH),
        },
        last_scan: scan::last(&app),
        guard: app.state::<GuardState>().reported(),
        update: app.state::<UpdateState>().info(),
        updated: is_first && first.updated,
        open_paths: to_wire(&early.paths),
        quick_scan: early.quick_scan,
        check_update: early.check_update,
        scan_now: is_first && first.launch.at_login && settings.scan_at_login,
        settings,
    }
}

fn to_wire(paths: &[impl AsRef<Path>]) -> Vec<WirePath> {
    paths.iter().map(|p| WirePath::from(p.as_ref())).collect()
}

/// Settings that cannot take effect are not kept.
#[tauri::command]
async fn save_settings(app: AppHandle, settings: Settings) -> Result<Settings, AppError> {
    in_background(move || {
        let state = app.state::<SettingsState>();
        let before = state.get();
        let saved = state.save(&app, settings)?;
        if saved.changes_protection(&before)
            && let Err(e) = guard::apply(&app, &saved)
        {
            let restored = state.save(&app, before)?;
            let _ = guard::apply(&app, &restored);
            return Err(e);
        }
        saved.apply_to_windows(&app);
        if (saved.language, saved.realtime) != (before.language, before.realtime) {
            tray::update(&app, &saved);
        }
        Ok(saved)
    })
    .await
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
    let paths: Vec<_> = picked
        .unwrap_or_default()
        .into_iter()
        .filter_map(|path| path.into_path().ok())
        .collect();
    to_wire(&paths)
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Page {
    Home,
    Releases,
    Issues,
    License,
}

/// The window can only name a page, so it cannot open just any address.
#[tauri::command]
async fn open_page(app: AppHandle, page: Page) -> Result<(), AppError> {
    let address = match page {
        Page::Home => HOMEPAGE.to_owned(),
        Page::Releases => format!("{HOMEPAGE}/releases"),
        Page::Issues => format!("{HOMEPAGE}/issues"),
        Page::License => format!("{HOMEPAGE}/blob/main/LICENSE"),
    };
    app.opener()
        .open_url(address, None::<&str>)
        .map_err(|e| AppError::with("open_page", e))
}

/// Someone started the app again while it was already running.
fn started_again(app: &AppHandle, arguments: Vec<String>, folder: &str) {
    let arguments = arguments.into_iter().skip(1).map(Into::into);
    let launch = Launch::new(arguments, Path::new(folder));
    if launch.at_login {
        return;
    }
    window::show(app);
    if !launch.paths.is_empty() {
        requests::send(app, Request::Scan(launch.paths));
    }
}

/// Whether another version ran before this one.
fn note_version(app: &AppHandle) -> bool {
    let Ok(folder) = app.path().app_data_dir() else {
        return false;
    };
    let file = folder.join(VERSION_FILE);
    let last: Option<String> = store::load(&file);
    if last.as_deref() != Some(VERSION)
        && let Err(e) = store::save(&file, &VERSION)
    {
        eprintln!("hexawall-desktop: could not note the version: {e}");
    }
    last.is_some_and(|last| last != VERSION)
}

fn set_up(app: &AppHandle) {
    let settings = SettingsState::load(app);
    let current = settings.get();
    app.manage(settings);
    let launch = Launch::of_this_process();
    let updated = note_version(app);

    tray::create(app, &current);
    notify::set_up(app);
    guard::apply_at_start(app, current);
    update::watch(app);
    // Created hidden, so that a start as a tray icon does not flash on the
    // screen. After an update the user waits for the window to come back.
    if launch.minimized && !updated {
        window::start_hidden(app);
    } else {
        window::show(app);
    }
    app.manage(FirstStart {
        launch,
        updated,
        is_done: AtomicBool::new(false),
    });
}

fn on_window_event(window: &tauri::Window, event: &WindowEvent) {
    let app = window.app_handle();
    let settings = || app.state::<SettingsState>().get();
    match event {
        WindowEvent::DragDrop(DragDropEvent::Drop { paths, .. }) => {
            requests::send(app, Request::Scan(paths.clone()));
        }
        WindowEvent::CloseRequested { api, .. } if settings().close_to_tray => {
            api.prevent_close();
            window::hide(app);
        }
        WindowEvent::Resized(_) | WindowEvent::Focused(false) if settings().minimize_to_tray => {
            window::hide_if_minimized(app);
        }
        _ => {}
    }
}

fn main() {
    let app = tauri::Builder::default()
        // First, so that a second copy ends before it does anything.
        .plugin(tauri_plugin_single_instance::init(
            |app, arguments, folder| started_again(app, arguments, &folder),
        ))
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .manage(ScanState::default())
        .manage(Findings::default())
        .manage(ProtectState::default())
        .manage(UpdateState::default())
        .manage(GuardState::default())
        .manage(TrayState::default())
        .manage(Explained::default())
        .manage(Requests::default())
        .setup(|app| {
            set_up(app.handle());
            Ok(())
        })
        .on_window_event(on_window_event)
        .invoke_handler(tauri::generate_handler![
            startup,
            save_settings,
            pick_paths,
            open_page,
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
        .build(tauri::generate_context!());
    match app {
        Ok(app) => app.run(|_app, _event| {
            // A click on the icon in the Dock.
            #[cfg(target_os = "macos")]
            if let tauri::RunEvent::Reopen { .. } = _event {
                window::show(_app);
            }
        }),
        Err(e) => {
            eprintln!("hexawall-desktop: {e}");
            std::process::exit(1);
        }
    }
}
