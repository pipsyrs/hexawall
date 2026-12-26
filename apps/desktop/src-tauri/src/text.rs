//! Everything shown outside the window. The window has its own dictionaries.

use crate::guard::Row;
use crate::scan::ScanRecord;
use crate::settings::Language;

#[derive(Clone, Copy)]
pub struct Text(pub Language);

type Message = (String, String);

impl Text {
    fn pick<T>(self, en: T, id: T) -> T {
        match self.0 {
            Language::En => en,
            Language::Id => id,
        }
    }

    pub fn open(self) -> &'static str {
        self.pick("Open HexaWall", "Buka HexaWall")
    }

    pub fn quick_scan(self) -> &'static str {
        self.pick("Quick scan", "Pindai cepat")
    }

    pub fn check_updates(self) -> &'static str {
        self.pick("Check for updates", "Periksa pembaruan")
    }

    pub fn quit(self) -> &'static str {
        self.pick("Quit", "Keluar")
    }

    pub fn protection(self, on: bool) -> &'static str {
        if on {
            self.pick("Real-time protection is on", "Proteksi real-time aktif")
        } else {
            self.pick("Real-time protection is off", "Proteksi real-time mati")
        }
    }

    pub fn still_running(self) -> Message {
        self.pick(
            (
                "HexaWall is still running",
                "Use the tray icon to open it again or to quit.",
            ),
            (
                "HexaWall tetap berjalan",
                "Pakai ikon tray untuk membukanya lagi atau keluar.",
            ),
        )
        .owned()
    }

    pub fn update_found(self, version: &str) -> Message {
        self.pick(
            (
                format!("HexaWall {version} is available"),
                "Open HexaWall to install the update.".to_owned(),
            ),
            (
                format!("HexaWall {version} tersedia"),
                "Buka HexaWall untuk memasang pembaruan.".to_owned(),
            ),
        )
    }

    pub fn scan_done(self, record: &ScanRecord, protected: bool) -> Message {
        let files = self.number(record.files);
        let threats = self.number(record.threats);
        let title = if record.threats > 0 {
            match (self.0, record.threats) {
                (Language::En, 1) => "1 threat found".to_owned(),
                (Language::En, _) => format!("{threats} threats found"),
                (Language::Id, _) => format!("{threats} ancaman ditemukan"),
            }
        } else if record.cancelled {
            self.pick("Scan stopped", "Pemindaian dihentikan")
                .to_owned()
        } else {
            self.pick("No threats found", "Tidak ada ancaman yang ditemukan")
                .to_owned()
        };

        let mut body = vec![self.pick(
            format!("Files checked: {files}."),
            format!("File diperiksa: {files}."),
        )];
        if record.unchecked > 0 {
            let unchecked = self.number(record.unchecked);
            body.push(self.pick(
                format!("Could not be checked: {unchecked}."),
                format!("Tidak bisa diperiksa: {unchecked}."),
            ));
        }
        body.push(format!("{}.", self.protection(protected)));
        if record.threats > 0 {
            body.push(
                self.pick(
                    "Open HexaWall to decide what to do.",
                    "Buka HexaWall untuk menentukan tindakan.",
                )
                .to_owned(),
            );
        }
        (title, body.join(" "))
    }

    pub fn scan_failed(self) -> Message {
        self.pick(
            (
                "The computer could not be checked",
                "Open HexaWall and start a scan to see why.",
            ),
            (
                "Komputer gagal diperiksa",
                "Buka HexaWall dan mulai pemindaian untuk melihat sebabnya.",
            ),
        )
        .owned()
    }

    pub fn protection_trouble(self) -> Message {
        self.pick(
            (
                "Real-time protection has a problem",
                "New files may not be checked. Open HexaWall for details.",
            ),
            (
                "Proteksi real-time bermasalah",
                "File baru mungkin tidak diperiksa. Buka HexaWall untuk detailnya.",
            ),
        )
        .owned()
    }

    /// One message for everything that was caught at about the same time.
    pub fn caught(self, rows: &[Row]) -> Option<Message> {
        let blocked = rows.iter().filter(|row| row.is_blocked()).count();
        let open = rows.len() - blocked;
        let title = match (blocked, open) {
            (0, 0) => return None,
            (0, _) => self.pick("Dangerous file found", "File berbahaya ditemukan"),
            (_, 0) => self.pick("Threat blocked", "Ancaman diblokir"),
            _ => self.pick("Threats found", "Ancaman ditemukan"),
        };
        let mut body: Vec<String> = rows.iter().take(3).map(Row::file_name).collect();
        if rows.len() > body.len() {
            let more = rows.len() - body.len();
            body.push(self.pick(format!("and {more} more"), format!("dan {more} lainnya")));
        }
        let mut body = format!("{}.", body.join(", "));
        body.push(' ');
        body.push_str(if open == 0 {
            self.pick("Moved to quarantine.", "Dipindahkan ke karantina.")
        } else {
            self.pick(
                "Open HexaWall to decide what to do.",
                "Buka HexaWall untuk menentukan tindakan.",
            )
        });
        Some((title.to_owned(), body))
    }

    /// With the separator that is usual in the language.
    fn number(self, value: u64) -> String {
        let digits = value.to_string();
        let mut text = String::new();
        for (index, digit) in digits.chars().enumerate() {
            if index > 0 && (digits.len() - index).is_multiple_of(3) {
                text.push(self.pick(',', '.'));
            }
            text.push(digit);
        }
        text
    }
}

trait Owned {
    fn owned(self) -> Message;
}

impl Owned for (&str, &str) {
    fn owned(self) -> Message {
        (self.0.to_owned(), self.1.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_are_grouped() {
        assert_eq!(Text(Language::En).number(0), "0");
        assert_eq!(Text(Language::En).number(999), "999");
        assert_eq!(Text(Language::En).number(1_234_567), "1,234,567");
        assert_eq!(Text(Language::Id).number(12_345), "12.345");
    }
}
