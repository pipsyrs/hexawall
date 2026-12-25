#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used)]

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use hexawall_cleaner::{Amount, Category, Cleaner};
use tempfile::TempDir;

const DAY: Duration = Duration::from_secs(24 * 60 * 60);

/// A pretend home folder. No test looks at the real one.
struct Home {
    base: TempDir,
}

impl Home {
    fn new() -> Self {
        let home = Self {
            base: tempfile::tempdir().unwrap(),
        };
        fs::create_dir_all(home.path("home")).unwrap();
        fs::create_dir_all(home.path("tmp")).unwrap();
        home
    }

    fn path(&self, path: &str) -> PathBuf {
        self.base.path().join(path)
    }

    fn write(&self, path: &str, size: usize) -> PathBuf {
        let path = self.path(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, vec![0; size]).unwrap();
        path
    }

    /// The change date of a file cannot be set back, so the clock is set forward.
    fn after(&self, time: Duration) -> Cleaner {
        Cleaner::new(self.path("home"), vec![self.path("tmp")]).at(SystemTime::now() + time)
    }

    fn amount(&self, category: Category, time: Duration) -> Amount {
        let found = self.after(time).find();
        found
            .into_iter()
            .find(|junk| junk.category == category)
            .unwrap()
            .amount
    }
}

#[test]
fn only_chosen_categories_are_removed() {
    let home = Home::new();
    let temporary = home.write("tmp/a/b/old", 10);
    let browser = home.write("home/.cache/mozilla/x", 20);
    let app = home.write("home/.cache/app/x", 30);
    let trash = home.write("home/.local/share/Trash/files/x", 40);
    let document = home.write("home/Documents/x", 50);

    let sizes: Vec<_> = home
        .after(8 * DAY)
        .find()
        .into_iter()
        .map(|junk| (junk.category, junk.amount.bytes))
        .collect();
    assert_eq!(
        sizes,
        [
            (Category::Temporary, 10),
            (Category::Thumbnails, 0),
            (Category::Browsers, 20),
            (Category::CrashReports, 0),
            (Category::AppCaches, 30),
            (Category::Trash, 40),
        ]
    );
    assert!(temporary.exists() && trash.exists());

    let cleaned = home
        .after(8 * DAY)
        .clean(&[Category::Temporary, Category::Trash]);
    assert_eq!((cleaned.removed.files, cleaned.removed.bytes), (2, 50));
    assert_eq!(cleaned.failed, 0);
    assert!(!temporary.exists() && !trash.exists());
    assert!(!home.path("tmp/a").exists());
    assert!(home.path("tmp").exists() && trash.parent().unwrap().exists());
    assert!(browser.exists() && app.exists() && document.exists());
}

#[test]
fn recent_files_stay_even_with_an_old_date() {
    let home = Home::new();
    let file = home.write("tmp/unpacked", 10);
    let long_ago = SystemTime::now() - 400 * DAY;
    fs::File::options()
        .write(true)
        .open(&file)
        .unwrap()
        .set_modified(long_ago)
        .unwrap();
    assert_eq!(home.amount(Category::Temporary, 6 * DAY).files, 0);
    home.after(6 * DAY).clean(&Category::ALL);
    assert!(file.exists());
    assert_eq!(home.amount(Category::Temporary, 8 * DAY).files, 1);
}

#[test]
fn links_are_removed_but_never_followed() {
    let home = Home::new();
    let precious = home.write("home/Documents/precious", 10);
    let folder = precious.parent().unwrap();
    symlink(folder, home.path("tmp/folder")).unwrap();
    symlink(&precious, home.path("tmp/file")).unwrap();
    // The whole cache folder may be a link as well.
    symlink(folder, home.path("home/.cache")).unwrap();

    home.after(30 * DAY).clean(&Category::ALL);
    assert!(precious.exists());
    assert!(!home.path("tmp/folder").is_symlink());
    assert!(home.path("home/.cache").is_symlink());
}

#[test]
fn folders_others_can_write_to_are_left_alone() {
    let home = Home::new();
    let file = home.write("tmp/shared/file", 10);
    let shared = file.parent().unwrap();
    fs::set_permissions(shared, fs::Permissions::from_mode(0o777)).unwrap();
    assert_eq!(home.amount(Category::Temporary, 30 * DAY).files, 0);
    // With the sticky bit, others cannot replace what is inside.
    fs::set_permissions(shared, fs::Permissions::from_mode(0o1777)).unwrap();
    assert_eq!(home.amount(Category::Temporary, 30 * DAY).files, 1);
}

#[test]
fn files_of_other_accounts_are_ignored() {
    // The real folder, but only measured. It always holds files of the system.
    let etc = Cleaner::new("/nonexistent".into(), vec![Path::new("/etc").into()]);
    let found = etc.at(SystemTime::now() + 30 * DAY).find();
    assert_eq!(found[0].amount, Amount::default());
}

#[test]
fn files_that_cannot_be_removed_are_counted() {
    let home = Home::new();
    let file = home.write("tmp/fixed/file", 10);
    let folder = file.parent().unwrap();
    fs::set_permissions(folder, fs::Permissions::from_mode(0o555)).unwrap();
    let cleaned = home.after(30 * DAY).clean(&[Category::Temporary]);
    fs::set_permissions(folder, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!((cleaned.removed.files, cleaned.failed), (0, 1));
    assert!(file.exists());
}

#[test]
fn the_largest_parts_are_named() {
    let home = Home::new();
    for (name, size) in [("a", 5), ("b", 50), ("c", 500), ("d", 1), ("e", 2)] {
        home.write(&format!("home/.cache/{name}/x"), size);
    }
    let found = home.after(2 * DAY).find();
    let caches = found
        .iter()
        .find(|junk| junk.category == Category::AppCaches)
        .unwrap();
    let names: Vec<_> = caches.parts.iter().map(|part| part.name.as_str()).collect();
    assert_eq!(names, ["c", "b", "a", "e"]);
}
