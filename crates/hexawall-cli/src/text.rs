use clap::ValueEnum;
use hexawall_core::{IssueKind, Verdict};
use hexawall_quarantine::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Language {
    En,
    Id,
}

impl Language {
    fn pick(self, en: &'static str, id: &'static str) -> &'static str {
        match self {
            Self::En => en,
            Self::Id => id,
        }
    }

    pub fn verdict(self, verdict: Verdict) -> &'static str {
        match verdict {
            Verdict::Clean => self.pick("CLEAN", "BERSIH"),
            Verdict::Unscannable => self.pick("NOT CHECKED", "TIDAK TERPERIKSA"),
            Verdict::Suspicious => self.pick("SUSPICIOUS", "MENCURIGAKAN"),
            Verdict::Malicious => self.pick("MALICIOUS", "BERBAHAYA"),
        }
    }

    pub fn issue(self, kind: IssueKind) -> &'static str {
        match kind {
            IssueKind::AccessDenied => self.pick("access denied", "akses ditolak"),
            IssueKind::NotFound => self.pick("not found", "tidak ditemukan"),
            IssueKind::ReadError => self.pick("could not be read", "tidak bisa dibaca"),
            IssueKind::Encrypted => self.pick("encrypted", "terenkripsi"),
            IssueKind::Corrupt => self.pick("damaged archive", "arsip rusak"),
            IssueKind::Unsupported => self.pick("unsupported format", "format tidak didukung"),
            IssueKind::LimitExceeded => self.pick("too large", "melewati batas ukuran"),
            IssueKind::Timeout => self.pick("took too long", "terlalu lama diperiksa"),
            IssueKind::WorkerCrashed => self.pick("scanner crashed", "pemindai terhenti"),
        }
    }

    pub fn quarantined(self) -> &'static str {
        self.pick("moved to quarantine", "dipindahkan ke karantina")
    }

    pub fn not_quarantined(self) -> &'static str {
        self.pick("not moved to quarantine", "tidak dikarantina")
    }

    pub fn quarantine_empty(self) -> &'static str {
        self.pick("Quarantine is empty.", "Karantina kosong.")
    }

    pub fn restored(self) -> &'static str {
        self.pick("Restored", "Dipulihkan")
    }

    pub fn deleted(self) -> &'static str {
        self.pick("Deleted", "Dihapus")
    }

    pub fn unreadable(self) -> &'static str {
        self.pick("items could not be read", "item tidak bisa dibaca")
    }

    pub fn quarantine_error(self, error: &Error) -> String {
        let text = match (self, error) {
            (Self::En, e) | (Self::Id, e @ Error::Io(_)) => return e.to_string(),
            (Self::Id, Error::Changed) => "file berubah setelah dipindai",
            (Self::Id, Error::Gone) => "file sudah tidak ada",
            (Self::Id, Error::Denied) => "akun ini tidak boleh memindahkan file itu",
            (Self::Id, Error::Protected) => "file milik sistem operasi",
            (Self::Id, Error::Exists) => "sudah ada file dengan nama itu",
            (Self::Id, Error::NoFolder) => "foldernya sudah tidak ada",
            (Self::Id, Error::Damaged) => "salinan di karantina rusak",
            (Self::Id, Error::Unknown) => "item itu tidak ada di karantina",
            (Self::Id, Error::Full) => "disk penuh",
        };
        text.to_owned()
    }

    pub fn inside(self) -> &'static str {
        self.pick("inside the archive", "di dalam arsip")
    }

    pub fn progress(self) -> &'static str {
        self.pick("files checked", "file diperiksa")
    }

    /// Deliberately never says that the computer is safe.
    pub fn conclusion(self, threats: bool, complete: bool) -> &'static str {
        match (threats, complete) {
            (true, _) => self.pick("Threats were found.", "Ancaman ditemukan."),
            (false, true) => self.pick("No threats found.", "Tidak ada ancaman yang ditemukan."),
            (false, false) => self.pick(
                "No threats found, but some files were not checked.",
                "Tidak ada ancaman yang ditemukan, tetapi sebagian file tidak terperiksa.",
            ),
        }
    }

    pub fn summary_labels(self) -> [&'static str; 5] {
        match self {
            Self::En => ["Files", "Malicious", "Suspicious", "Not checked", "Time"],
            Self::Id => [
                "File",
                "Berbahaya",
                "Mencurigakan",
                "Tidak terperiksa",
                "Waktu",
            ],
        }
    }

    pub fn weak_sandbox(self) -> &'static str {
        self.pick(
            "Note: this system does not support full isolation of the scanner.",
            "Catatan: sistem ini tidak mendukung isolasi penuh untuk pemindai.",
        )
    }
}
