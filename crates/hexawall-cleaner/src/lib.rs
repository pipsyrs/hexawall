//! Finds and removes files that no longer serve a purpose.
//!
//! Only fixed folders are touched, links are never followed, and files that
//! were in use recently stay.

mod places;
mod sweep;

use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};

use sweep::Sweep;

const DAY: Duration = Duration::from_secs(24 * 60 * 60);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Temporary,
    Thumbnails,
    Browsers,
    CrashReports,
    AppCaches,
    Trash,
}

impl Category {
    pub const ALL: [Self; 6] = [
        Self::Temporary,
        Self::Thumbnails,
        Self::Browsers,
        Self::CrashReports,
        Self::AppCaches,
        Self::Trash,
    ];

    /// Younger files may still be in use.
    fn min_age(self) -> Duration {
        match self {
            Self::Temporary => 7 * DAY,
            Self::Thumbnails | Self::Browsers | Self::AppCaches => DAY,
            // The user threw these away, or nothing reads them again.
            Self::CrashReports | Self::Trash => Duration::ZERO,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Amount {
    pub files: u64,
    pub bytes: u64,
}

/// A folder that takes up much of a category, so people can see what it is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Part {
    pub name: String,
    pub bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Junk {
    pub category: Category,
    #[serde(flatten)]
    pub amount: Amount,
    /// The largest folders first.
    pub parts: Vec<Part>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Cleaned {
    pub removed: Amount,
    /// Files that could not be removed.
    pub failed: u64,
}

pub struct Cleaner {
    home: PathBuf,
    temporary: Vec<PathBuf>,
    now: SystemTime,
}

impl Cleaner {
    /// `None` if this account has no home folder.
    pub fn of_user() -> Option<Self> {
        let home = std::env::home_dir().filter(|home| home.is_absolute() && home.is_dir())?;
        Some(Self::new(home, places::temporary()))
    }

    pub fn new(home: PathBuf, temporary: Vec<PathBuf>) -> Self {
        Self {
            home,
            temporary,
            now: SystemTime::now(),
        }
    }

    /// Judges the age of files as if it were another time.
    pub fn at(mut self, now: SystemTime) -> Self {
        self.now = now;
        self
    }

    fn sweep(&self, category: Category, remove: bool) -> Sweep {
        Sweep::new(self.now.checked_sub(category.min_age()), remove)
    }

    /// Measures without changing anything.
    pub fn find(&self) -> Vec<Junk> {
        Category::ALL
            .into_iter()
            .map(|category| self.measure(category))
            .collect()
    }

    fn measure(&self, category: Category) -> Junk {
        const LISTED_PARTS: usize = 4;
        let mut sweep = self.sweep(category, false);
        let mut total = Amount::default();
        let mut parts = Vec::new();
        for place in self.places(category) {
            for (name, amount) in sweep.run(&place) {
                total.files += amount.files;
                total.bytes += amount.bytes;
                parts.push(Part {
                    name,
                    bytes: amount.bytes,
                });
            }
        }
        parts.retain(|part| part.bytes > 0);
        parts.sort_by_key(|part| std::cmp::Reverse(part.bytes));
        parts.truncate(LISTED_PARTS);
        Junk {
            category,
            amount: total,
            parts,
        }
    }

    /// Looks again instead of trusting an earlier list, which may be outdated.
    pub fn clean(&self, categories: &[Category]) -> Cleaned {
        let mut cleaned = Cleaned::default();
        for category in Category::ALL {
            if !categories.contains(&category) {
                continue;
            }
            let mut sweep = self.sweep(category, true);
            for place in self.places(category) {
                for (_, amount) in sweep.run(&place) {
                    cleaned.removed.files += amount.files;
                    cleaned.removed.bytes += amount.bytes;
                }
            }
            cleaned.failed += sweep.failed;
        }
        cleaned
    }

    fn places(&self, category: Category) -> Vec<sweep::Place> {
        places::of(category, &self.home, &self.temporary)
    }
}
