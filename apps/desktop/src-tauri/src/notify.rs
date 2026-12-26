//! Messages on the desktop, for when nobody is looking at the window.

use tauri::{AppHandle, Manager};
use tauri_plugin_notification::NotificationExt;

use crate::guard::Row;
use crate::scan::ScanRecord;
use crate::settings::SettingsState;
use crate::text::Text;
use crate::window;

/// A click on any message opens the window.
pub fn set_up(app: &AppHandle) {
    let handle = app.clone();
    if let Err(e) = app.notification().on_action(move |_| window::show(&handle)) {
        eprintln!("hexawall-desktop: clicks on messages are ignored: {e}");
    }
}

fn text(app: &AppHandle) -> Text {
    Text(app.state::<SettingsState>().get().language)
}

fn send(app: &AppHandle, (title, body): (String, String)) {
    let message = app.notification().builder().title(title).body(body);
    if let Err(e) = message.show() {
        eprintln!("hexawall-desktop: could not show a message: {e}");
    }
}

pub fn still_running(app: &AppHandle) {
    send(app, text(app).still_running());
}

pub fn update_found(app: &AppHandle, version: &str) {
    send(app, text(app).update_found(version));
}

/// The health check after signing in, or any other scan.
pub fn scan_done(app: &AppHandle, record: &ScanRecord, protected: bool) {
    send(app, text(app).scan_done(record, protected));
}

pub fn scan_failed(app: &AppHandle) {
    send(app, text(app).scan_failed());
}

pub fn caught(app: &AppHandle, rows: &[Row]) {
    if let Some(message) = text(app).caught(rows) {
        send(app, message);
    }
}

pub fn protection_trouble(app: &AppHandle) {
    send(app, text(app).protection_trouble());
}
