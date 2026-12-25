use std::fmt;
use std::fs::{File, Metadata};
use std::io;
use std::path::Path;
use std::str::FromStr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hexawall_core::{Detection, Verdict, WirePath};
use serde::{Deserialize, Serialize};

use crate::blob::BlobKey;
use crate::{Error, Finding};

pub const FORMAT: u32 = 1;

/// Also the file name, so only hexadecimal digits are accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ItemId([u8; 16]);

impl fmt::Display for ItemId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&to_hex(&self.0))
    }
}

impl FromStr for ItemId {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Error> {
        from_hex(text).map(Self).ok_or(Error::Unknown)
    }
}

impl TryFrom<String> for ItemId {
    type Error = Error;

    fn try_from(text: String) -> Result<Self, Error> {
        text.parse()
    }
}

impl From<ItemId> for String {
    fn from(id: ItemId) -> Self {
        id.to_string()
    }
}

/// A file in quarantine, as shown to the user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Item {
    pub id: ItemId,
    pub path: WirePath,
    pub size: u64,
    pub sha256: String,
    pub verdict: Verdict,
    pub detections: Vec<Detection>,
    /// Milliseconds since 1970.
    pub quarantined_at: u64,
}

/// Everything needed to restore the file.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Record {
    pub format: u32,
    key: String,
    mode: Option<u32>,
    modified_at: Option<u64>,
    pub item: Item,
}

impl Record {
    pub fn new(path: &Path, metadata: &Metadata, finding: &Finding) -> Result<Self, Error> {
        Ok(Self {
            format: FORMAT,
            key: to_hex(&random::<32>()?),
            mode: mode(metadata),
            modified_at: metadata.modified().ok().and_then(to_millis),
            item: Item {
                id: ItemId(random()?),
                path: path.into(),
                size: metadata.len(),
                sha256: finding.sha256.clone().ok_or(Error::Changed)?,
                verdict: finding.verdict,
                detections: finding.detections.clone(),
                quarantined_at: to_millis(SystemTime::now()).unwrap_or_default(),
            },
        })
    }

    pub fn key(&self) -> Result<BlobKey, Error> {
        from_hex(&self.key).ok_or(Error::Damaged)
    }

    pub fn apply_attributes(&self, file: &File) -> io::Result<()> {
        if let Some(time) = self.modified_at {
            file.set_modified(UNIX_EPOCH + Duration::from_millis(time))?;
        }
        #[cfg(unix)]
        if let Some(mode) = self.mode {
            use std::os::unix::fs::PermissionsExt;
            // Never brings back the right to run as another user.
            file.set_permissions(std::fs::Permissions::from_mode(mode & 0o777))?;
        }
        Ok(())
    }
}

#[cfg(unix)]
fn mode(metadata: &Metadata) -> Option<u32> {
    Some(std::os::unix::fs::PermissionsExt::mode(
        &metadata.permissions(),
    ))
}

#[cfg(windows)]
fn mode(_: &Metadata) -> Option<u32> {
    None
}

fn to_millis(time: SystemTime) -> Option<u64> {
    let since = time.duration_since(UNIX_EPOCH).ok()?;
    u64::try_from(since.as_millis()).ok()
}

fn random<const N: usize>() -> Result<[u8; N], Error> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|e| Error::Io(io::Error::other(e.to_string())))?;
    Ok(bytes)
}

pub fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn from_hex<const N: usize>(text: &str) -> Option<[u8; N]> {
    let is_plain = |b: u8| matches!(b, b'0'..=b'9' | b'a'..=b'f');
    if text.len() != 2 * N || !text.bytes().all(is_plain) {
        return None;
    }
    let mut bytes = [0; N];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_cannot_point_outside_the_vault() {
        let id = "0123456789abcdef0123456789abcdef";
        assert_eq!(id.parse::<ItemId>().unwrap().to_string(), id);
        for bad in [
            "",
            "../../../../../../etc/passwd....",
            "0123456789ABCDEF0123456789abcdef",
            "+123456789abcdef0123456789abcdef",
        ] {
            assert!(bad.parse::<ItemId>().is_err(), "{bad}");
        }
    }
}
