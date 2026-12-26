//! The icon next to the clock.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Mutex, PoisonError};

use tauri::menu::{Menu, MenuBuilder, MenuItemBuilder};
use tauri::tray::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager};

use crate::requests::{self, Request};
use crate::settings::Settings;
use crate::text::Text;
use crate::window;

#[derive(Default)]
pub struct TrayState(Mutex<Option<TrayIcon>>);

/// The app works without the icon too, so a failure is only written down.
pub fn create(app: &AppHandle, settings: &Settings) {
    // The library that draws the icon on Linux is loaded now, and panics if it is missing.
    let built = catch_unwind(AssertUnwindSafe(|| build(app, settings)));
    match built {
        Ok(Ok(icon)) => {
            *app.state::<TrayState>()
                .0
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(icon);
        }
        Ok(Err(e)) => eprintln!("hexawall-desktop: no tray icon: {e}"),
        Err(_) => eprintln!("hexawall-desktop: no tray icon: a system library is missing"),
    }
}

fn build(app: &AppHandle, settings: &Settings) -> tauri::Result<TrayIcon> {
    let mut builder = TrayIconBuilder::with_id("main")
        .tooltip("HexaWall")
        .menu(&menu(app, settings)?)
        .show_menu_on_left_click(cfg!(target_os = "macos"))
        .on_menu_event(|app, event| match event.id().as_ref() {
            "open" => window::show(app),
            "quit" => app.exit(0),
            // The window runs these, because it also shows how they go.
            "scan" => requests::send(app, Request::QuickScan),
            "update" => {
                window::show(app);
                requests::send(app, Request::CheckUpdate);
            }
            _ => {}
        })
        .on_tray_icon_event(|icon, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
                && !cfg!(target_os = "macos")
            {
                window::show(icon.app_handle());
            }
        });
    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }
    builder.build(app)
}

fn menu(app: &AppHandle, settings: &Settings) -> tauri::Result<Menu<tauri::Wry>> {
    let text = Text(settings.language);
    let status = MenuItemBuilder::with_id("status", text.protection(settings.realtime))
        .enabled(false)
        .build(app)?;
    MenuBuilder::new(app)
        .item(&status)
        .separator()
        .text("open", text.open())
        .text("scan", text.quick_scan())
        .text("update", text.check_updates())
        .separator()
        .text("quit", text.quit())
        .build()
}

/// Follows a new language or a changed protection.
pub fn update(app: &AppHandle, settings: &Settings) {
    let state = app.state::<TrayState>();
    let icon = state.0.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(icon) = icon.as_ref()
        && let Err(e) = menu(app, settings).and_then(|menu| icon.set_menu(Some(menu)))
    {
        eprintln!("hexawall-desktop: could not change the tray menu: {e}");
    }
}

/// Whether the user can really see the icon. GNOME, for one, needs an extension.
pub fn is_visible(app: &AppHandle) -> bool {
    let exists = app
        .state::<TrayState>()
        .0
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .is_some();
    exists && has_place()
}

#[cfg(target_os = "linux")]
fn has_place() -> bool {
    const NAME: &str = "org.kde.StatusNotifierWatcher";
    let ask = || -> zbus::Result<bool> {
        let bus = zbus::blocking::connection::Builder::session()?
            .method_timeout(std::time::Duration::from_secs(1))
            .build()?;
        let watcher = zbus::blocking::Proxy::new(&bus, NAME, "/StatusNotifierWatcher", NAME)?;
        watcher.get_property("IsStatusNotifierHostRegistered")
    };
    ask().unwrap_or(false)
}

#[cfg(not(target_os = "linux"))]
fn has_place() -> bool {
    true
}
