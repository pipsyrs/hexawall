//! Showing and hiding the window, with the tray icon as the way back.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tauri::{AppHandle, Manager, WebviewWindow};

use crate::{notify, tray};

/// Set after the user was told once where the window went.
#[derive(Default)]
pub struct Explained(AtomicBool);

fn main_window(app: &AppHandle) -> Option<WebviewWindow> {
    app.get_webview_window("main")
}

fn report(result: tauri::Result<()>) {
    if let Err(e) = result {
        eprintln!("hexawall-desktop: could not change the window: {e}");
    }
}

pub fn show(app: &AppHandle) {
    if let Some(window) = main_window(app) {
        report(window.unminimize());
        report(window.show());
        report(window.set_focus());
    }
}

/// Without a tray the window would be out of reach, so it is minimized then.
pub fn hide(app: &AppHandle) {
    let Some(window) = main_window(app) else {
        return;
    };
    if !tray::is_visible(app) {
        report(window.minimize());
        return;
    }
    report(window.hide());
    if !app.state::<Explained>().0.swap(true, Ordering::Relaxed) {
        notify::still_running(app);
    }
}

/// For a start without a window. The tray of the desktop may start later than this app.
pub fn start_hidden(app: &AppHandle) {
    let app = app.clone();
    std::thread::spawn(move || {
        for _ in 0..20 {
            if tray::is_visible(&app) {
                return;
            }
            std::thread::sleep(Duration::from_secs(1));
        }
        if let Some(window) = main_window(&app)
            && !window.is_visible().unwrap_or(true)
        {
            report(window.minimize());
            report(window.show());
            // Some desktops ignore the request for a window they have not shown yet.
            report(window.minimize());
        }
    });
}

/// Hides the window soon if it turns out to be minimized. Systems announce this
/// in different ways, and some only once their animation has ended.
pub fn hide_if_minimized(app: &AppHandle) {
    let app = app.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(400));
        if let Some(window) = main_window(&app)
            && window.is_minimized().unwrap_or(false)
            && window.is_visible().unwrap_or(false)
            && tray::is_visible(&app)
        {
            hide(&app);
        }
    });
}

/// Wayland keeps it to itself when a window is minimized.
pub fn knows_when_minimized() -> bool {
    let is_set = |name| std::env::var_os(name).is_some_and(|value| !value.is_empty());
    let forced_x11 = std::env::var_os("GDK_BACKEND").is_some_and(|backend| backend == "x11");
    !cfg!(target_os = "linux") || !is_set("WAYLAND_DISPLAY") || forced_x11
}

/// The user is looking at the window, so it can speak for itself.
pub fn is_in_use(app: &AppHandle) -> bool {
    main_window(app).is_some_and(|window| {
        window.is_visible().unwrap_or(false)
            && window.is_focused().unwrap_or(false)
            && !window.is_minimized().unwrap_or(false)
    })
}
