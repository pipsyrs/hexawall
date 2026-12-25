use std::io::{self, BufRead, BufReader, Cursor, Read, Seek};

use bzip2::read::MultiBzDecoder;
use flate2::read::MultiGzDecoder;
use hexawall_core::IssueKind;
use lzma_rust2::XzReader;
use sevenz_rust2::{ArchiveReader, EntryDecision, Password};
use zip::ZipArchive;

use crate::zstd::ZstdReader;

/// Small files may compress extremely well without being an attack.
const RATIO_GRACE: u64 = 10 * 1024 * 1024;
/// Enough for the strongest usual settings. More would let a small file use up the memory.
const DECODER_MEMORY: u64 = 160 * 1024 * 1024;
/// How many bytes `detect` needs to see.
pub const HEAD_SIZE: usize = 262;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Seekable(Seekable),
    Stream(Stream),
    /// Known to contain files that HexaWall cannot unpack.
    Unsupported,
}

/// Formats that need to jump around in the archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Seekable {
    Zip,
    SevenZip,
}

/// Formats that can be read from start to end, whatever their size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stream {
    Gzip,
    Bzip2,
    Xz,
    Zstd,
    Tar,
    Deb,
}

pub fn detect(head: &[u8]) -> Option<Kind> {
    const SIGNATURES: &[(&[u8], Kind)] = &[
        (b"PK\x03\x04", Kind::Seekable(Seekable::Zip)),
        (b"PK\x05\x06", Kind::Seekable(Seekable::Zip)),
        (SEVEN_ZIP, Kind::Seekable(Seekable::SevenZip)),
        (b"\x1f\x8b\x08", Kind::Stream(Stream::Gzip)),
        (b"\xfd7zXZ\0", Kind::Stream(Stream::Xz)),
        (b"\x28\xb5\x2f\xfd", Kind::Stream(Stream::Zstd)),
        (b"!<arch>\ndebian-binary", Kind::Stream(Stream::Deb)),
        (b"Rar!\x1a\x07", Kind::Unsupported),
        (b"MSCF\0\0\0\0", Kind::Unsupported),
        (b"\xed\xab\xee\xdb", Kind::Unsupported),
    ];
    if let Some((_, kind)) = SIGNATURES.iter().find(|(s, _)| head.starts_with(s)) {
        Some(*kind)
    } else if head.starts_with(b"BZh") && head.get(4..10) == Some(b"1AY&SY") {
        Some(Kind::Stream(Stream::Bzip2))
    } else if head.get(257..262) == Some(b"ustar") {
        Some(Kind::Stream(Stream::Tar))
    } else {
        None
    }
}

const SEVEN_ZIP: &[u8] = b"7z\xbc\xaf\x27\x1c";

/// Receives archive contents one entry at a time.
pub trait Visitor {
    /// Reads and scans one entry. Returns `false` to stop unpacking.
    fn entry(&mut self, name: &str, reader: &mut dyn Read, max_size: Option<u64>) -> bool;
    fn issue(&mut self, name: Option<&str>, kind: IssueKind);
    fn max_entries(&self) -> u64;
    fn max_ratio(&self) -> u64;
}

pub fn unpack_seekable(
    kind: Seekable,
    source: impl Read + Seek,
    size: u64,
    visitor: &mut dyn Visitor,
) {
    match kind {
        Seekable::Zip => unpack_zip(source, size, visitor),
        Seekable::SevenZip => unpack_7z(source, size, visitor),
    }
}

/// `size` is unknown for a large file inside another archive.
pub fn unpack_stream(
    kind: Stream,
    name: &str,
    source: &mut dyn Read,
    size: Option<u64>,
    visitor: &mut dyn Visitor,
) {
    let cap = size.map(|size| ratio_cap(size, visitor.max_ratio()));
    let mut single = |ending, reader: &mut dyn Read| {
        visitor.entry(&unpacked_name(name, ending), reader, cap);
    };
    match kind {
        Stream::Gzip => single("gz", &mut MultiGzDecoder::new(source)),
        Stream::Bzip2 => single("bz2", &mut MultiBzDecoder::new(source)),
        Stream::Xz => {
            let limit = (DECODER_MEMORY / 1024) as u32;
            single("xz", &mut XzReader::new_mem_limit(source, true, limit));
        }
        Stream::Zstd => {
            let source = BufReader::new(source);
            single("zst", &mut ZstdReader::new(source, DECODER_MEMORY));
        }
        Stream::Tar => unpack_tar(source, visitor),
        Stream::Deb => unpack_deb(source, visitor),
    }
}

/// Archives attached to the end of a program, as self-extracting installers do.
/// Anything that turns out not to be an archive is ignored.
pub fn unpack_attached(data: &[u8], visitor: &mut dyn Visitor) {
    if declared_zip_entries(data).is_some()
        && ZipArchive::new(Cursor::new(data)).is_ok_and(|archive| !archive.is_empty())
    {
        unpack_zip(Cursor::new(data), data.len() as u64, visitor);
    }
    // The unpacking program itself may contain the signature, too.
    let starts = memchr::memmem::find_iter(data, SEVEN_ZIP)
        // Without a checksum, the library would guess and mix up two archives.
        .filter(|at| data.get(at + 8..at + 12).is_some_and(|sum| sum != [0; 4]))
        .take(4);
    for start in starts {
        let archive = &data[start..];
        let limit = (DECODER_MEMORY / 1024) as usize;
        if sevenz_rust2::Archive::read_with_memory_limit(
            &mut Cursor::new(archive),
            &Password::empty(),
            limit,
        )
        .is_ok_and(|archive| !archive.files.is_empty())
        {
            return unpack_7z(Cursor::new(archive), archive.len() as u64, visitor);
        }
    }
}

fn ratio_cap(compressed: u64, max_ratio: u64) -> u64 {
    compressed.saturating_mul(max_ratio).max(RATIO_GRACE)
}

/// `a.tar.gz` holds `a.tar`, and `a.tgz` does as well.
fn unpacked_name(name: &str, ending: &str) -> String {
    let name = name.rsplit(['/', '\\']).next().unwrap_or_default();
    let Some((stem, extension)) = name.rsplit_once('.') else {
        return name.to_owned();
    };
    match extension.to_ascii_lowercase().as_str() {
        "tgz" | "tbz" | "tbz2" | "txz" | "tzst" => format!("{stem}.tar"),
        extension if extension == ending => stem.to_owned(),
        _ => name.to_owned(),
    }
}

fn unpack_zip(mut source: impl Read + Seek, size: u64, visitor: &mut dyn Visitor) {
    let declared = read_tail(&mut source, size).and_then(|tail| declared_zip_entries(&tail));
    let Ok(mut archive) = ZipArchive::new(source) else {
        return visitor.issue(None, IssueKind::Corrupt);
    };
    // Entries with duplicate names overwrite each other in the index, which can hide malware.
    if declared.is_some_and(|n| n != archive.len()) {
        visitor.issue(None, IssueKind::Corrupt);
    }
    for index in 0..archive.len() {
        if index as u64 >= visitor.max_entries() {
            return visitor.issue(None, IssueKind::LimitExceeded);
        }
        let (name, encrypted, compressed) = match archive.by_index_raw(index) {
            Ok(entry) => (
                String::from_utf8_lossy(entry.name_raw()).into_owned(),
                entry.encrypted(),
                entry.compressed_size().min(size),
            ),
            Err(_) => {
                visitor.issue(None, IssueKind::Corrupt);
                continue;
            }
        };
        if encrypted {
            visitor.issue(Some(&name), IssueKind::Encrypted);
            continue;
        }
        let cap = ratio_cap(compressed, visitor.max_ratio());
        match archive.by_index(index) {
            Ok(mut entry) => {
                if !visitor.entry(&name, &mut entry, Some(cap)) {
                    return;
                }
            }
            Err(zip::result::ZipError::UnsupportedArchive(_)) => {
                visitor.issue(Some(&name), IssueKind::Unsupported);
            }
            Err(_) => visitor.issue(Some(&name), IssueKind::Corrupt),
        }
    }
}

/// The end record of a ZIP and the longest comment that may follow it.
const ZIP_TAIL: u64 = 22 + 0xffff;

fn read_tail(source: &mut (impl Read + Seek), size: u64) -> Option<Vec<u8>> {
    let mut tail = Vec::new();
    source
        .seek(io::SeekFrom::Start(size.saturating_sub(ZIP_TAIL)))
        .ok()?;
    source.take(ZIP_TAIL).read_to_end(&mut tail).ok()?;
    source.rewind().ok()?;
    Some(tail)
}

/// Entry count from the end-of-central-directory record, unless it uses ZIP64.
fn declared_zip_entries(data: &[u8]) -> Option<usize> {
    const RECORD_SIZE: usize = 22;
    let tail = &data[data.len().saturating_sub(ZIP_TAIL as usize)..];
    let start = tail
        .windows(RECORD_SIZE)
        .rposition(|w| w.starts_with(b"PK\x05\x06"))?;
    let count = u16::from_le_bytes(tail.get(start + 10..start + 12)?.try_into().ok()?);
    (count != u16::MAX).then_some(count.into())
}

fn unpack_7z(source: impl Read + Seek, size: u64, visitor: &mut dyn Visitor) {
    use sevenz_rust2::Error;

    let limit = (DECODER_MEMORY / 1024) as usize;
    let cap = ratio_cap(size, visitor.max_ratio());
    let mut seen = 0;
    let result = ArchiveReader::new_with_memory_limit(source, Password::empty(), limit).and_then(
        |mut archive| {
            // The sandboxed worker has no use for more threads.
            archive.set_thread_count(1);
            archive.for_each_entries_with_decision(|entry, reader| {
                seen += 1;
                if seen > visitor.max_entries() {
                    visitor.issue(None, IssueKind::LimitExceeded);
                    return Ok(EntryDecision::Stop);
                }
                if entry.is_directory() {
                    return Ok(EntryDecision::Continue);
                }
                Ok(if visitor.entry(entry.name(), reader, Some(cap)) {
                    EntryDecision::Continue
                } else {
                    EntryDecision::Stop
                })
            })
        },
    );
    if let Err(e) = result {
        let kind = match e {
            Error::PasswordRequired | Error::MaybeBadPassword(_) => IssueKind::Encrypted,
            Error::UnsupportedCompressionMethod(method) if method.contains("AES") => {
                IssueKind::Encrypted
            }
            Error::UnsupportedCompressionMethod(_)
            | Error::Unsupported(_)
            | Error::ExternalUnsupported
            | Error::UnsupportedVersion { .. } => IssueKind::Unsupported,
            Error::MaxMemLimited { .. } => IssueKind::LimitExceeded,
            _ => IssueKind::Corrupt,
        };
        visitor.issue(None, kind);
    }
}

fn unpack_tar(source: &mut dyn Read, visitor: &mut dyn Visitor) {
    let mut archive = tar::Archive::new(source);
    let Ok(entries) = archive.entries() else {
        return visitor.issue(None, IssueKind::Corrupt);
    };
    for (index, entry) in entries.enumerate() {
        if index as u64 >= visitor.max_entries() {
            return visitor.issue(None, IssueKind::LimitExceeded);
        }
        let Ok(mut entry) = entry else {
            return visitor.issue(None, IssueKind::Corrupt);
        };
        let name = String::from_utf8_lossy(&entry.path_bytes()).into_owned();
        // A tar entry cannot be larger than the archive unless it is sparse.
        if !visitor.entry(&name, &mut entry, None) {
            return;
        }
    }
}

/// Debian packages: 60-byte text headers, each followed by one file.
fn unpack_deb(source: &mut dyn Read, visitor: &mut dyn Visitor) {
    let mut source = BufReader::new(source);
    source.consume_exactly(8);
    for _ in 0..visitor.max_entries() {
        match source.fill_buf() {
            Ok([]) => return,
            Ok(_) => {}
            Err(_) => return visitor.issue(None, IssueKind::Corrupt),
        }
        let mut header = [0; 60];
        let size = source
            .read_exact(&mut header)
            .ok()
            .filter(|()| header.ends_with(b"`\n"))
            .and_then(|()| std::str::from_utf8(&header[48..58]).ok())
            .and_then(|size| size.trim().parse::<u64>().ok());
        let Some(size) = size else {
            return visitor.issue(None, IssueKind::Corrupt);
        };
        let name = String::from_utf8_lossy(&header[..16]);
        let name = name.trim_end().trim_end_matches('/');
        let mut entry = (&mut source).take(size);
        if !visitor.entry(name, &mut entry, None) {
            return;
        }
        // Entries start at even offsets.
        let rest = entry.limit() + size % 2;
        source.consume_exactly(rest);
    }
    visitor.issue(None, IssueKind::LimitExceeded);
}

trait Skip {
    /// A short read shows up as a missing header afterwards.
    fn consume_exactly(&mut self, count: u64);
}

impl<R: Read> Skip for BufReader<R> {
    fn consume_exactly(&mut self, count: u64) {
        let _ = io::copy(&mut self.take(count), &mut io::sink());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unpacked_files_keep_a_useful_name() {
        assert_eq!(unpacked_name("a/b.tar.gz", "gz"), "b.tar");
        assert_eq!(unpacked_name("b.TGZ", "gz"), "b.tar");
        assert_eq!(unpacked_name("b.exe.bz2", "bz2"), "b.exe");
        assert_eq!(unpacked_name("b.dat", "xz"), "b.dat");
        assert_eq!(unpacked_name("b", "xz"), "b");
    }
}
