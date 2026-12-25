use serde::{Deserialize, Serialize};

/// Ordered from least to most severe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Clean,
    Unscannable,
    Suspicious,
    Malicious,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DetectionSource {
    Hash,
    Yara,
    Heuristic,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Detection {
    pub verdict: Verdict,
    pub source: DetectionSource,
    pub rule: String,
    pub reason: String,
    /// Path inside an archive, if the match was not in the file itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IssueKind {
    AccessDenied,
    NotFound,
    ReadError,
    Encrypted,
    Corrupt,
    Unsupported,
    LimitExceeded,
    Timeout,
    WorkerCrashed,
}

/// Why a file, or part of it, could not be checked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Issue {
    pub kind: IssueKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member: Option<String>,
}

impl Issue {
    pub fn new(kind: IssueKind) -> Self {
        Self { kind, member: None }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileReport {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    pub size: u64,
    #[serde(default)]
    pub detections: Vec<Detection>,
    #[serde(default)]
    pub issues: Vec<Issue>,
}

impl FileReport {
    /// Enough to explain a verdict without exceeding the message size limit.
    pub const MAX_ENTRIES: usize = 32;

    pub fn failed(kind: IssueKind) -> Self {
        Self {
            issues: vec![Issue::new(kind)],
            ..Self::default()
        }
    }

    pub fn verdict(&self) -> Verdict {
        let fallback = if self.issues.is_empty() {
            Verdict::Clean
        } else {
            Verdict::Unscannable
        };
        self.detections
            .iter()
            .map(|d| d.verdict)
            .max()
            .map_or(fallback, |v| v.max(fallback))
    }

    pub fn add_detection(&mut self, detection: Detection) {
        if self.detections.len() < Self::MAX_ENTRIES {
            self.detections.push(detection);
        } else if detection.verdict > self.verdict() {
            // Never let a flood of weak matches hide a strong one.
            self.detections[Self::MAX_ENTRIES - 1] = detection;
        }
    }

    pub fn add_issue(&mut self, issue: Issue) {
        if self.issues.len() < Self::MAX_ENTRIES {
            self.issues.push(issue);
        }
    }
}

/// Bounds that stop hostile files from exhausting resources.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    /// Larger files are read in blocks, where rules that look at the whole file cannot match.
    pub max_in_memory_size: u64,
    pub max_archive_depth: u32,
    pub max_archive_entries: u64,
    /// Total bytes unpacked while scanning one file on disk.
    pub max_unpacked_size: u64,
    /// Bytes held in memory at once while scanning one file on disk.
    pub max_buffered_size: u64,
    pub max_ratio: u64,
    pub yara_timeout_secs: u64,
}

impl Default for Limits {
    fn default() -> Self {
        const MIB: u64 = 1024 * 1024;
        Self {
            // Large enough for browsers, whose main program exceeds 300 MiB.
            max_in_memory_size: 400 * MIB,
            max_archive_depth: 5,
            // Large Java programs hold more than 60,000 files.
            max_archive_entries: 1_000_000,
            max_unpacked_size: 16 * 1024 * MIB,
            max_buffered_size: 512 * MIB,
            max_ratio: 200,
            yara_timeout_secs: 30,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn detection(verdict: Verdict) -> Detection {
        Detection {
            verdict,
            source: DetectionSource::Yara,
            rule: "r".into(),
            reason: String::new(),
            member: None,
        }
    }

    #[test]
    fn issues_never_count_as_clean() {
        assert_eq!(FileReport::default().verdict(), Verdict::Clean);
        assert_eq!(
            FileReport::failed(IssueKind::Encrypted).verdict(),
            Verdict::Unscannable
        );
    }

    #[test]
    fn strongest_detection_wins_over_issues() {
        let mut report = FileReport::failed(IssueKind::Corrupt);
        report.add_detection(detection(Verdict::Suspicious));
        assert_eq!(report.verdict(), Verdict::Suspicious);
        report.add_detection(detection(Verdict::Malicious));
        assert_eq!(report.verdict(), Verdict::Malicious);
    }

    #[test]
    fn weak_match_flood_does_not_hide_malicious() {
        let mut report = FileReport::default();
        for _ in 0..FileReport::MAX_ENTRIES * 2 {
            report.add_detection(detection(Verdict::Suspicious));
        }
        report.add_detection(detection(Verdict::Malicious));
        assert_eq!(report.detections.len(), FileReport::MAX_ENTRIES);
        assert_eq!(report.verdict(), Verdict::Malicious);
    }
}
