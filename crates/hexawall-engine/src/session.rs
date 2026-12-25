use std::fs::File;
use std::io::{self, BufReader, Cursor, Read, Seek};
use std::time::Duration;

use hexawall_core::{Detection, DetectionSource, FileReport, Issue, IssueKind, Limits, Verdict};
use sha2::{Digest, Sha256};
use yara_x::Scanner;

use crate::archive::{self, Kind, Seekable, Visitor};
use crate::blocks::{self, BlockReader};
use crate::signatures::detections;
use crate::{Engine, heuristics};

const MAX_MEMBER_NAME: usize = 512;

/// Scans files one after another. Create one per thread.
pub struct Session<'e> {
    engine: &'e Engine,
    scanner: Scanner<'e>,
    limits: Limits,
}

/// Progress of a single file on disk, including everything nested inside it.
#[derive(Default)]
struct Progress {
    report: FileReport,
    unpacked: u64,
    buffered: u64,
}

impl Progress {
    fn is_malicious(&self) -> bool {
        self.report.verdict() == Verdict::Malicious
    }
}

impl<'e> Session<'e> {
    pub(crate) fn new(engine: &'e Engine, limits: Limits) -> Self {
        let mut scanner = Scanner::new(&engine.rules);
        scanner.set_timeout(Duration::from_secs(limits.yara_timeout_secs));
        Self {
            engine,
            scanner,
            limits,
        }
    }

    pub fn scan_file(&mut self, name: &str, file: &mut File) -> FileReport {
        match self.scan_open_file(name, file) {
            Ok(report) => report,
            Err(e) => FileReport::failed(io_issue(&e)),
        }
    }

    fn scan_open_file(&mut self, name: &str, file: &mut File) -> io::Result<FileReport> {
        let limit = self.limits.max_in_memory_size;
        let size = file.metadata()?.len();
        if size <= limit {
            let mut data = Vec::new();
            // The file may grow while it is being read.
            if file.take(limit + 1).read_to_end(&mut data)? as u64 <= limit {
                return Ok(self.scan_bytes(name, &data));
            }
            file.rewind()?;
        }
        self.scan_large_file(name, file, size)
    }

    /// Reads the file in blocks, so its size does not matter.
    fn scan_large_file(
        &mut self,
        name: &str,
        file: &mut File,
        size: u64,
    ) -> io::Result<FileReport> {
        let mut progress = Progress::default();
        let read = self.inspect_stream(&mut progress, name, None, file, Some(size), 0);
        progress.report.size = read.size;
        if let Some(kind) = read.archive
            && !progress.is_malicious()
        {
            file.rewind()?;
            let mut unpacker = Unpacker {
                session: self,
                progress: &mut progress,
                parent: None,
                depth: 0,
            };
            archive::unpack_seekable(kind, BufReader::new(file), read.size, &mut unpacker);
        }
        Ok(progress.report)
    }

    pub fn scan_bytes(&mut self, name: &str, data: &[u8]) -> FileReport {
        let mut progress = Progress {
            report: FileReport {
                size: data.len() as u64,
                ..FileReport::default()
            },
            unpacked: 0,
            buffered: data.len() as u64,
        };
        self.inspect(&mut progress, name, None, data, 0);
        progress.report
    }

    /// Checks data of any size while unpacking it in the same pass. An archive
    /// that needs to jump around is returned to the caller instead.
    fn inspect_stream(
        &mut self,
        progress: &mut Progress,
        name: &str,
        member: Option<&str>,
        source: &mut dyn Read,
        size: Option<u64>,
        depth: u32,
    ) -> StreamResult {
        let mut reader = BlockReader::new(self.engine, source);
        let head = reader.head();
        for mut detection in heuristics::inspect(name, head) {
            detection.member = member.map(str::to_owned);
            progress.report.add_detection(detection);
        }
        let kind = archive::detect(head);
        let mut unpacker = Unpacker {
            session: self,
            progress,
            parent: member,
            depth,
        };
        let archive = match kind {
            Some(Kind::Stream(kind)) => {
                if unpacker.may_go_deeper() {
                    archive::unpack_stream(kind, name, &mut reader, size, &mut unpacker);
                }
                None
            }
            Some(Kind::Seekable(kind)) => Some(kind),
            Some(Kind::Unsupported) => {
                unpacker.issue(None, IssueKind::Unsupported);
                None
            }
            None => None,
        };

        let result = reader.finish();
        if member.is_none() {
            progress.report.sha256 = Some(to_hex(&result.hash));
        }
        if self.engine.hashes.contains(&result.hash) {
            progress.report.add_detection(known_hash(member));
        }
        for mut detection in result.detections {
            detection.member = member.map(str::to_owned);
            progress.report.add_detection(detection);
        }
        for kind in result.issues {
            progress.report.add_issue(Issue {
                kind,
                member: member.map(str::to_owned),
            });
        }
        StreamResult {
            size: result.size,
            archive,
        }
    }

    fn inspect(
        &mut self,
        progress: &mut Progress,
        name: &str,
        member: Option<&str>,
        data: &[u8],
        depth: u32,
    ) {
        let hash: [u8; 32] = Sha256::digest(data).into();
        if member.is_none() {
            progress.report.sha256 = Some(to_hex(&hash));
        }
        if self.engine.hashes.contains(&hash) {
            progress.report.add_detection(known_hash(member));
            return;
        }

        self.match_rules(progress, member, data);
        if progress.is_malicious() {
            return;
        }
        for mut detection in heuristics::inspect(name, data) {
            detection.member = member.map(str::to_owned);
            progress.report.add_detection(detection);
        }

        let mut unpacker = Unpacker {
            session: self,
            progress,
            parent: member,
            depth,
        };
        match archive::detect(data) {
            Some(Kind::Unsupported) => unpacker.issue(None, IssueKind::Unsupported),
            Some(kind) if unpacker.may_go_deeper() => {
                let size = data.len() as u64;
                match kind {
                    Kind::Seekable(kind) => {
                        archive::unpack_seekable(kind, Cursor::new(data), size, &mut unpacker);
                    }
                    Kind::Stream(kind) => {
                        let mut source = data;
                        archive::unpack_stream(kind, name, &mut source, Some(size), &mut unpacker);
                    }
                    Kind::Unsupported => {}
                }
            }
            Some(_) => {}
            None => {
                if heuristics::is_native_program(data) && depth < unpacker.max_depth() {
                    archive::unpack_attached(data, &mut unpacker);
                }
            }
        }
    }

    fn match_rules(&mut self, progress: &mut Progress, member: Option<&str>, data: &[u8]) {
        let results = match self.scanner.scan(data) {
            Ok(results) => results,
            Err(e) => {
                progress.report.add_issue(Issue {
                    kind: blocks::issue(&e),
                    member: member.map(str::to_owned),
                });
                return;
            }
        };
        for mut detection in detections(&results) {
            detection.member = member.map(str::to_owned);
            progress.report.add_detection(detection);
        }
    }
}

struct StreamResult {
    size: u64,
    archive: Option<Seekable>,
}

struct Unpacker<'a, 'e> {
    session: &'a mut Session<'e>,
    progress: &'a mut Progress,
    parent: Option<&'a str>,
    depth: u32,
}

impl Unpacker<'_, '_> {
    fn max_depth(&self) -> u32 {
        self.session.limits.max_archive_depth
    }

    fn may_go_deeper(&mut self) -> bool {
        let allowed = self.depth < self.max_depth();
        if !allowed {
            self.issue(None, IssueKind::LimitExceeded);
        }
        allowed
    }

    fn member_name(&self, name: &str) -> String {
        let full = match self.parent {
            Some(parent) => format!("{parent}/{name}"),
            None => name.to_owned(),
        };
        full.chars().take(MAX_MEMBER_NAME).collect()
    }
}

impl Visitor for Unpacker<'_, '_> {
    fn entry(&mut self, name: &str, reader: &mut dyn Read, max_size: Option<u64>) -> bool {
        let limits = &self.session.limits;
        let allowed = limits
            .max_unpacked_size
            .saturating_sub(self.progress.unpacked)
            .min(max_size.unwrap_or(u64::MAX));
        let in_memory = limits.max_in_memory_size.min(
            limits
                .max_buffered_size
                .saturating_sub(self.progress.buffered),
        );
        let member = self.member_name(name);

        let mut source = Limited {
            source: reader,
            left: allowed,
            exceeded: false,
            failed: false,
        };
        let mut data = Vec::new();
        // Whatever was readable is scanned, even from a damaged entry.
        let _ = (&mut source).take(in_memory + 1).read_to_end(&mut data);
        let buffered = data.len() as u64;
        self.progress.buffered += buffered;
        let size = if buffered > in_memory {
            let read = self.session.inspect_stream(
                self.progress,
                name,
                Some(&member),
                &mut Cursor::new(data).chain(&mut source),
                None,
                self.depth + 1,
            );
            if read.archive.is_some() {
                self.issue(Some(name), IssueKind::LimitExceeded);
            }
            read.size
        } else {
            if !data.is_empty() {
                self.session
                    .inspect(self.progress, name, Some(&member), &data, self.depth + 1);
            }
            buffered
        };
        self.progress.buffered -= buffered;
        self.progress.unpacked += size;

        if source.exceeded {
            self.issue(Some(name), IssueKind::LimitExceeded);
        } else if source.failed {
            self.issue(Some(name), IssueKind::Corrupt);
        }
        if self.progress.unpacked >= self.session.limits.max_unpacked_size {
            self.issue(None, IssueKind::LimitExceeded);
            return false;
        }
        !self.progress.is_malicious()
    }

    fn issue(&mut self, name: Option<&str>, kind: IssueKind) {
        let member = match name {
            Some(name) => Some(self.member_name(name)),
            None => self.parent.map(str::to_owned),
        };
        self.progress.report.add_issue(Issue { kind, member });
    }

    fn max_entries(&self) -> u64 {
        self.session.limits.max_archive_entries
    }

    fn max_ratio(&self) -> u64 {
        self.session.limits.max_ratio
    }
}

/// Ends the data at the limit or at the first error, and remembers which it was.
struct Limited<'a> {
    source: &'a mut dyn Read,
    left: u64,
    exceeded: bool,
    failed: bool,
}

impl Read for Limited<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() || self.exceeded || self.failed {
            return Ok(0);
        }
        let mut probe = [0];
        let target = match usize::try_from(self.left) {
            Ok(0) => &mut probe[..],
            Ok(left) if left < buffer.len() => &mut buffer[..left],
            _ => buffer,
        };
        match self.source.read(target) {
            Ok(n) if n > 0 && self.left == 0 => {
                self.exceeded = true;
                Ok(0)
            }
            Ok(n) => {
                self.left -= n as u64;
                Ok(n)
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => Err(e),
            Err(_) => {
                self.failed = true;
                Ok(0)
            }
        }
    }
}

fn known_hash(member: Option<&str>) -> Detection {
    Detection {
        verdict: Verdict::Malicious,
        source: DetectionSource::Hash,
        rule: "Known_Malware_Hash".to_owned(),
        reason: "Identical to a file on the known malware list".to_owned(),
        member: member.map(str::to_owned),
    }
}

fn io_issue(error: &io::Error) -> IssueKind {
    match error.kind() {
        io::ErrorKind::PermissionDenied => IssueKind::AccessDenied,
        io::ErrorKind::NotFound => IssueKind::NotFound,
        _ => IssueKind::ReadError,
    }
}

fn to_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    bytes
        .iter()
        .flat_map(|b| [b >> 4, b & 15])
        .map(|n| DIGITS[usize::from(n)] as char)
        .collect()
}
