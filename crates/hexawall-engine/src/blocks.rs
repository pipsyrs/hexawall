use std::io::{self, Read};
use std::time::Duration;

use hexawall_core::{Detection, IssueKind};
use sha2::{Digest, Sha256};
use yara_x::{ScanError, blocks};

use crate::Engine;
use crate::archive::HEAD_SIZE;
use crate::signatures::detections;

const BLOCK_SIZE: usize = 4 * 1024 * 1024;
/// Repeated in the next block, so that text across the border is still found.
const OVERLAP: usize = 64 * 1024;
/// The scanner measures all blocks together. A stuck file is stopped from
/// outside the worker, which knows how large the file is.
const TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);

/// Hashes and scans everything that is read through it.
pub struct BlockReader<'a, 'e> {
    source: &'a mut dyn Read,
    scanner: blocks::Scanner<'e>,
    hasher: Sha256,
    buffer: Vec<u8>,
    /// How much of the buffer has been handed out.
    position: usize,
    /// Offset of the buffer in the data.
    base: usize,
    size: u64,
    ended: bool,
    issues: Vec<IssueKind>,
}

pub struct BlockResult {
    pub size: u64,
    pub hash: [u8; 32],
    pub detections: Vec<Detection>,
    pub issues: Vec<IssueKind>,
}

impl<'a, 'e> BlockReader<'a, 'e> {
    pub fn new(engine: &'e Engine, source: &'a mut dyn Read) -> Self {
        let mut scanner = blocks::Scanner::new(&engine.rules);
        scanner.set_timeout(TIMEOUT);
        Self {
            source,
            scanner,
            hasher: Sha256::new(),
            buffer: Vec::new(),
            position: 0,
            base: 0,
            size: 0,
            ended: false,
            issues: Vec::new(),
        }
    }

    /// The first bytes, without consuming them.
    pub fn head(&mut self) -> &[u8] {
        if self.size == 0 {
            self.next_block();
        }
        const { assert!(HEAD_SIZE < BLOCK_SIZE) };
        &self.buffer
    }

    fn next_block(&mut self) {
        if self.ended {
            return;
        }
        let kept = self.buffer.len().min(OVERLAP);
        let dropped = self.buffer.len() - kept;
        self.buffer.drain(..dropped);
        self.base += dropped;
        self.position = kept;

        let read = self
            .source
            .take(BLOCK_SIZE as u64)
            .read_to_end(&mut self.buffer);
        if read.is_err() {
            self.issues.push(IssueKind::ReadError);
        }
        let new = &self.buffer[kept..];
        self.ended = read.is_err() || new.len() < BLOCK_SIZE;
        if new.is_empty() {
            return;
        }
        self.size += new.len() as u64;
        self.hasher.update(new);
        if let Err(e) = self.scanner.scan(self.base, &self.buffer) {
            self.issues.push(issue(&e));
        }
    }

    /// Reads what is left, then reports on the whole data.
    pub fn finish(mut self) -> BlockResult {
        while !self.ended {
            self.next_block();
        }
        let found = match self.scanner.finish() {
            Ok(results) => detections(&results),
            Err(e) => {
                self.issues.push(issue(&e));
                Vec::new()
            }
        };
        self.issues.dedup();
        BlockResult {
            size: self.size,
            hash: self.hasher.finalize().into(),
            detections: found,
            issues: self.issues,
        }
    }
}

impl Read for BlockReader<'_, '_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.position == self.buffer.len() {
            self.next_block();
        }
        let rest = &self.buffer[self.position..];
        let count = rest.len().min(buffer.len());
        buffer[..count].copy_from_slice(&rest[..count]);
        self.position += count;
        Ok(count)
    }
}

pub fn issue(error: &ScanError) -> IssueKind {
    match error {
        ScanError::Timeout => IssueKind::Timeout,
        _ => IssueKind::ReadError,
    }
}
