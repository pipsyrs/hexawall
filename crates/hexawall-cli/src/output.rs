use std::io::{self, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use hexawall_core::{FileReport, Verdict, WirePath, escape_untrusted};
use hexawall_quarantine::{Error, Item, Listing};
use hexawall_scanner::{ScanEvent, ScanSummary};
use serde::Serialize;

use crate::text::Language;

const PROGRESS_INTERVAL: Duration = Duration::from_millis(200);

/// Prints findings as they arrive. File names are untrusted and always escaped.
pub struct Printer {
    language: Language,
    verbose: bool,
    show_progress: bool,
    files: u64,
    last_progress: Instant,
}

impl Printer {
    pub fn new(language: Language, verbose: bool, show_progress: bool) -> Self {
        Self {
            language,
            verbose,
            show_progress,
            files: 0,
            last_progress: Instant::now(),
        }
    }

    pub fn event(&mut self, event: &ScanEvent) {
        match event {
            ScanEvent::File { path, report } => {
                self.files += 1;
                self.file(path, report);
            }
            ScanEvent::Skipped { path, kind } if self.verbose => {
                let path = path.as_deref().unwrap_or(Path::new("?"));
                self.line(Verdict::Unscannable, path);
                self.detail(self.language.issue(*kind), None);
            }
            ScanEvent::Skipped { .. } => {}
        }
        self.progress();
    }

    fn file(&self, path: &Path, report: &FileReport) {
        let verdict = report.verdict();
        if verdict == Verdict::Clean || (verdict == Verdict::Unscannable && !self.verbose) {
            return;
        }
        self.line(verdict, path);
        for found in &report.detections {
            let text = format!("{}: {}", found.rule, found.reason);
            self.detail(&text, found.member.as_deref());
        }
        if self.verbose {
            for issue in &report.issues {
                self.detail(self.language.issue(issue.kind), issue.member.as_deref());
            }
        }
    }

    pub fn moved(&self, result: &Result<Item, Error>) {
        match result {
            Ok(item) => self.detail(
                &format!("{}: {}", self.language.quarantined(), item.id),
                None,
            ),
            Err(e) => {
                let reason = self.language.quarantine_error(e);
                self.detail(
                    &format!("{}: {reason}", self.language.not_quarantined()),
                    None,
                );
            }
        }
    }

    fn line(&self, verdict: Verdict, path: &Path) {
        self.clear_progress();
        let path = escape_untrusted(&path.to_string_lossy());
        print(&format!("{}  {path}", self.language.verdict(verdict)));
    }

    fn detail(&self, text: &str, member: Option<&str>) {
        let text = escape_untrusted(text);
        match member {
            Some(member) => print(&format!(
                "    {text} ({} {})",
                self.language.inside(),
                escape_untrusted(member)
            )),
            None => print(&format!("    {text}")),
        }
    }

    fn progress(&mut self) {
        if self.show_progress && self.last_progress.elapsed() >= PROGRESS_INTERVAL {
            self.last_progress = Instant::now();
            eprint!("\r{} {}", self.files, self.language.progress());
        }
    }

    fn clear_progress(&self) {
        if self.show_progress {
            eprint!("\r\u{1b}[K");
        }
    }

    pub fn finish(&self, summary: &ScanSummary) {
        self.clear_progress();
        let threats = summary.malicious + summary.suspicious > 0;
        let [files, malicious, suspicious, unchecked, time] = self.language.summary_labels();
        print(&format!(
            "\n{}\n\n{files}: {}\n{malicious}: {}\n{suspicious}: {}\n{unchecked}: {}\n{time}: {:.1}s",
            self.language.conclusion(threats, summary.is_complete()),
            summary.files,
            summary.malicious,
            summary.suspicious,
            summary.unscannable + summary.skipped,
            summary.duration.as_secs_f64(),
        ));
        if !summary.sandboxed {
            print(self.language.weak_sandbox());
        }
    }
}

/// A closed pipe, as in `hexawall scan . | head`, must not cause a panic.
pub fn print(text: &str) {
    let _ = writeln!(io::stdout().lock(), "{text}");
}

pub fn quarantine(listing: &Listing, language: Language) {
    if listing.items.is_empty() {
        print(language.quarantine_empty());
    }
    for item in &listing.items {
        let path = item.original_path().unwrap_or_default();
        print(&format!(
            "{}  {}  {}",
            item.id,
            language.verdict(item.verdict),
            escape_untrusted(&path.to_string_lossy())
        ));
    }
    if listing.damaged > 0 {
        eprintln!("hexawall: {} {}", listing.damaged, language.unreadable());
    }
}

#[derive(Serialize)]
struct Finding {
    path: Option<WirePath>,
    verdict: Verdict,
    /// The item in quarantine, if the file was moved there.
    #[serde(skip_serializing_if = "Option::is_none")]
    quarantined: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    quarantine_error: Option<String>,
    #[serde(flatten)]
    report: FileReport,
}

#[derive(Serialize)]
struct Summary {
    files: u64,
    bytes: u64,
    malicious: u64,
    suspicious: u64,
    unscannable: u64,
    skipped: u64,
    complete: bool,
    sandboxed: bool,
    duration_ms: u128,
}

#[derive(Serialize)]
struct Document<'a> {
    schema: u32,
    version: &'static str,
    summary: Summary,
    findings: &'a [Finding],
}

/// Collects everything that is not clean for `--json`.
#[derive(Default)]
pub struct JsonReport {
    findings: Vec<Finding>,
}

impl JsonReport {
    pub fn add(&mut self, event: &ScanEvent, moved: Option<Result<Item, Error>>) {
        let (path, report) = match event {
            ScanEvent::File { path, report } => (Some(path), report.clone()),
            ScanEvent::Skipped { path, kind } => (path.as_ref(), FileReport::failed(*kind)),
        };
        let verdict = report.verdict();
        let (quarantined, quarantine_error) = match moved {
            Some(Ok(item)) => (Some(item.id.to_string()), None),
            Some(Err(e)) => (None, Some(e.to_string())),
            None => (None, None),
        };
        if verdict != Verdict::Clean {
            self.findings.push(Finding {
                quarantined,
                quarantine_error,
                path: path.map(|p| WirePath::from(p.as_path())),
                verdict,
                report,
            });
        }
    }

    pub fn print(&self, summary: &ScanSummary) -> io::Result<()> {
        let document = Document {
            schema: 1,
            version: crate::VERSION,
            summary: Summary {
                files: summary.files,
                bytes: summary.bytes,
                malicious: summary.malicious,
                suspicious: summary.suspicious,
                unscannable: summary.unscannable,
                skipped: summary.skipped,
                complete: summary.is_complete(),
                sandboxed: summary.sandboxed,
                duration_ms: summary.duration.as_millis(),
            },
            findings: &self.findings,
        };
        let mut output = io::stdout().lock();
        serde_json::to_writer_pretty(&mut output, &document)?;
        writeln!(output)
    }
}
