use std::path::PathBuf;
use std::sync::{Mutex, PoisonError};
use std::thread;

use hexawall_core::WirePath;
use hexawall_platform as platform;
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager, Theme};

use crate::error::AppError;
use crate::store;

const FILE: &str = "settings.json";
const MAX_EXCLUSIONS: usize = 500;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    En,
    Id,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThemeChoice {
    System,
    Light,
    Dark,
}

/// Matches `DEFAULT_SETTINGS` in state.svelte.ts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    pub language: Language,
    pub theme: ThemeChoice,
    pub accent: String,
    pub text_size: u32,
    /// Files scanned at once, or 0 to decide automatically.
    pub jobs: usize,
    pub exclusions: Vec<WirePath>,
    pub check_updates: bool,
    /// The system keeps the truth, which `SettingsState::load` reads.
    pub launch_at_login: bool,
    /// Starts as a tray icon when the system starts the app, not when the user opens it.
    pub start_minimized: bool,
    /// Scans and reports the health of the computer when the system starts the app.
    pub scan_at_login: bool,
    pub close_to_tray: bool,
    pub minimize_to_tray: bool,
    pub realtime: bool,
    /// Real-time protection also locks away what only looks dangerous.
    pub block_suspicious: bool,
    pub install_updates: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            language: Language::En,
            theme: ThemeChoice::System,
            accent: "#228cfa".to_owned(),
            text_size: 100,
            jobs: 0,
            exclusions: Vec::new(),
            check_updates: true,
            launch_at_login: false,
            start_minimized: true,
            scan_at_login: true,
            close_to_tray: true,
            minimize_to_tray: false,
            realtime: true,
            block_suspicious: false,
            install_updates: false,
        }
    }
}

pub fn max_jobs() -> usize {
    thread::available_parallelism().map_or(1, |n| n.get().min(16))
}

impl Settings {
    /// The file can be edited by hand, so every value is brought into range.
    fn normalized(mut self) -> Self {
        let default = Self::default();
        let is_color = self.accent.len() == 7
            && self.accent.starts_with('#')
            && self.accent[1..].bytes().all(|b| b.is_ascii_hexdigit());
        self.accent = if is_color {
            self.accent.to_ascii_lowercase()
        } else {
            default.accent
        };
        self.text_size = self.text_size.clamp(80, 150);
        self.jobs = self.jobs.min(max_jobs());
        self.exclusions.truncate(MAX_EXCLUSIONS);
        self
    }

    pub fn excluded_paths(&self) -> Vec<PathBuf> {
        self.exclusions
            .iter()
            .filter_map(WirePath::to_path_buf)
            .collect()
    }

    /// Whether real-time protection has to start over to follow `self`.
    pub fn changes_protection(&self, before: &Self) -> bool {
        let relevant = |s: &Self| (s.realtime, s.block_suspicious, s.exclusions.clone());
        relevant(self) != relevant(before)
    }

    /// Lets the title bar follow the chosen theme.
    pub fn apply_to_windows(&self, app: &AppHandle) {
        let theme = match self.theme {
            ThemeChoice::System => None,
            ThemeChoice::Light => Some(Theme::Light),
            ThemeChoice::Dark => Some(Theme::Dark),
        };
        for window in app.webview_windows().values() {
            let _ = window.set_theme(theme);
        }
    }
}

pub struct SettingsState(Mutex<Settings>);

impl SettingsState {
    pub fn load(app: &AppHandle) -> Self {
        let settings = path(app)
            .ok()
            .and_then(|path| store::load::<Settings>(&path))
            .unwrap_or_default();
        let mut settings = settings.normalized();
        let home = app.path().home_dir().ok();
        settings.launch_at_login = home.as_deref().is_some_and(platform::is_autostart);
        // Older versions wrote other options. A build from source must not take the
        // place of the installed app, though.
        if let Some(home) = home
            && settings.launch_at_login
            && !cfg!(debug_assertions)
            && let Err(e) = platform::set_autostart(&home, true, settings.start_minimized)
        {
            eprintln!("hexawall-desktop: could not renew the autostart entry: {e}");
        }
        Self(Mutex::new(settings))
    }

    pub fn get(&self) -> Settings {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn save(&self, app: &AppHandle, settings: Settings) -> Result<Settings, AppError> {
        let settings = settings.normalized();
        // Held while writing so that two quick changes reach the disk in order.
        let mut current = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let startup = |s: &Settings| (s.launch_at_login, s.launch_at_login && s.start_minimized);
        if startup(&settings) != startup(&current) {
            let failed = |e: String| AppError::with("autostart", e);
            let home = app.path().home_dir().map_err(|e| failed(e.to_string()))?;
            platform::set_autostart(&home, settings.launch_at_login, settings.start_minimized)
                .map_err(|e| failed(e.to_string()))?;
        }
        *current = settings.clone();
        store::save(&path(app)?, &settings).map_err(|e| AppError::with("settings", e))?;
        Ok(settings)
    }
}

fn path(app: &AppHandle) -> Result<PathBuf, AppError> {
    app.path()
        .app_config_dir()
        .map(|folder| folder.join(FILE))
        .map_err(|e| AppError::with("settings", e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn english_is_the_default_language() {
        assert_eq!(Settings::default().language, Language::En);
        assert_eq!(
            Settings::default().clone().normalized(),
            Settings::default()
        );
    }

    #[test]
    fn older_files_with_other_values_still_load() {
        let settings: Settings =
            serde_json::from_str(r#"{"language":"id","maxFileSizeMb":50}"#).unwrap();
        assert_eq!(settings.language, Language::Id);
        assert_eq!(settings.accent, Settings::default().accent);
    }

    #[test]
    fn only_some_settings_restart_the_protection() {
        let before = Settings::default();
        let theme = Settings {
            theme: ThemeChoice::Dark,
            ..before.clone()
        };
        assert!(!theme.changes_protection(&before));
        let off = Settings {
            realtime: false,
            ..before.clone()
        };
        assert!(off.changes_protection(&before));
        let skipping = Settings {
            exclusions: vec![WirePath::Text("/a".into())],
            ..before.clone()
        };
        assert!(skipping.changes_protection(&before));
    }

    #[test]
    fn extreme_values_are_brought_into_range() {
        let settings = Settings {
            accent: "#é1234".to_owned(),
            text_size: 9000,
            jobs: 9000,
            ..Settings::default()
        }
        .normalized();
        assert_eq!(settings.accent, Settings::default().accent);
        assert_eq!(settings.text_size, 150);
        assert_eq!(settings.jobs, max_jobs());
    }
}
