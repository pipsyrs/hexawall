use std::path::{Path, PathBuf};

use crate::Category;
use crate::sweep::Place;

/// Environment variables are not used where a wrong value could point at the
/// user's own files.
pub fn temporary() -> Vec<PathBuf> {
    if cfg!(windows) {
        // Set by Windows for every account.
        std::env::var_os("LOCALAPPDATA")
            .map(|local| Path::new(&local).join("Temp"))
            .into_iter()
            .collect()
    } else if cfg!(target_os = "macos") {
        let folder = std::env::temp_dir();
        let private = ["/var/folders", "/private/var/folders"];
        if private.iter().any(|p| folder.starts_with(p)) {
            vec![folder]
        } else {
            Vec::new()
        }
    } else {
        vec!["/tmp".into(), "/var/tmp".into()]
    }
}

const LINUX_BROWSERS: &[&str] = &[
    "google-chrome",
    "chromium",
    "mozilla",
    "BraveSoftware",
    "microsoft-edge",
    "vivaldi",
    "opera",
];
const MAC_BROWSERS: &[&str] = &[
    "Google/Chrome",
    "Chromium",
    "Firefox",
    "BraveSoftware",
    "Microsoft Edge",
    "com.apple.Safari",
];
/// Folders that hold browser profiles, relative to `AppData\Local`.
const WINDOWS_BROWSERS: &[&str] = &[
    r"Google\Chrome\User Data",
    r"Chromium\User Data",
    r"Microsoft\Edge\User Data",
    r"BraveSoftware\Brave-Browser\User Data",
    r"Mozilla\Firefox\Profiles",
];

pub fn of(category: Category, home: &Path, temporary: &[PathBuf]) -> Vec<Place> {
    if category == Category::Temporary {
        return temporary.iter().map(Place::folder).collect();
    }
    if cfg!(windows) {
        on_windows(category, &home.join(r"AppData\Local"))
    } else if cfg!(target_os = "macos") {
        on_macos(category, home)
    } else {
        on_linux(category, home)
    }
}

fn on_linux(category: Category, home: &Path) -> Vec<Place> {
    let cache = home.join(".cache");
    match category {
        Category::Temporary => Vec::new(),
        Category::Thumbnails => vec![Place::folder(cache.join("thumbnails"))],
        Category::Browsers => inside(&cache, LINUX_BROWSERS),
        Category::CrashReports => vec![Place::folder(home.join(".local/share/apport/coredump"))],
        Category::AppCaches => {
            let mut skipped = vec!["thumbnails"];
            skipped.extend(LINUX_BROWSERS);
            vec![Place::folder(cache).without(&skipped)]
        }
        Category::Trash => {
            let trash = home.join(".local/share/Trash");
            ["files", "info", "expunged"]
                .map(|name| Place::folder(trash.join(name)))
                .into()
        }
    }
}

fn on_macos(category: Category, home: &Path) -> Vec<Place> {
    let caches = home.join("Library/Caches");
    match category {
        Category::Temporary | Category::Thumbnails => Vec::new(),
        Category::Browsers => inside(&caches, MAC_BROWSERS),
        Category::CrashReports => vec![Place::folder(home.join("Library/Logs/DiagnosticReports"))],
        Category::AppCaches => {
            let mut skipped = vec!["Google"];
            skipped.extend(MAC_BROWSERS);
            vec![Place::folder(caches).without(&skipped)]
        }
        Category::Trash => vec![Place::folder(home.join(".Trash"))],
    }
}

/// Windows has no common cache folder, and its recycle bin needs its own
/// system call, so those two are left out.
fn on_windows(category: Category, local: &Path) -> Vec<Place> {
    match category {
        Category::Browsers => WINDOWS_BROWSERS
            .iter()
            .filter_map(|browser| std::fs::read_dir(local.join(browser)).ok())
            .flatten()
            .flatten()
            .flat_map(|profile| {
                ["Cache", "Code Cache", "GPUCache", "cache2"]
                    .map(|name| Place::folder(profile.path().join(name)))
            })
            .collect(),
        Category::CrashReports => vec![Place::folder(local.join("CrashDumps"))],
        _ => Vec::new(),
    }
}

fn inside(folder: &Path, names: &[&str]) -> Vec<Place> {
    names
        .iter()
        .map(|name| Place::folder(folder.join(name)))
        .collect()
}
