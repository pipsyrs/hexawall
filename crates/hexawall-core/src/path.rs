use std::ffi::OsString;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// A path that survives JSON even when it is not valid Unicode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum WirePath {
    Text(String),
    Bytes { bytes: Vec<u8> },
    Wide { wide: Vec<u16> },
}

impl From<&Path> for WirePath {
    fn from(path: &Path) -> Self {
        match path.to_str() {
            Some(text) => Self::Text(text.to_owned()),
            None => encode_raw(path),
        }
    }
}

impl WirePath {
    /// Returns `None` when the encoding belongs to another operating system.
    pub fn to_path_buf(&self) -> Option<PathBuf> {
        match self {
            Self::Text(text) => Some(PathBuf::from(text)),
            Self::Bytes { bytes } => decode_bytes(bytes).map(PathBuf::from),
            Self::Wide { wide } => decode_wide(wide).map(PathBuf::from),
        }
    }
}

#[cfg(unix)]
fn encode_raw(path: &Path) -> WirePath {
    use std::os::unix::ffi::OsStrExt;
    WirePath::Bytes {
        bytes: path.as_os_str().as_bytes().to_vec(),
    }
}

#[cfg(windows)]
fn encode_raw(path: &Path) -> WirePath {
    use std::os::windows::ffi::OsStrExt;
    WirePath::Wide {
        wide: path.as_os_str().encode_wide().collect(),
    }
}

#[cfg(unix)]
fn decode_bytes(bytes: &[u8]) -> Option<OsString> {
    use std::os::unix::ffi::OsStringExt;
    Some(OsString::from_vec(bytes.to_vec()))
}

#[cfg(windows)]
fn decode_bytes(_: &[u8]) -> Option<OsString> {
    None
}

#[cfg(unix)]
fn decode_wide(_: &[u16]) -> Option<OsString> {
    None
}

#[cfg(windows)]
fn decode_wide(wide: &[u16]) -> Option<OsString> {
    use std::os::windows::ffi::OsStringExt;
    Some(OsString::from_wide(wide))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(path: &Path) -> PathBuf {
        let json = serde_json::to_string(&WirePath::from(path)).unwrap();
        let wire: WirePath = serde_json::from_str(&json).unwrap();
        wire.to_path_buf().unwrap()
    }

    #[test]
    fn unicode_path_is_plain_text() {
        let path = Path::new("/tmp/laporan é.pdf");
        assert_eq!(
            serde_json::to_string(&WirePath::from(path)).unwrap(),
            "\"/tmp/laporan é.pdf\""
        );
        assert_eq!(round_trip(path), path);
    }

    #[cfg(unix)]
    #[test]
    fn non_unicode_path_is_lossless() {
        use std::os::unix::ffi::OsStringExt;
        let path = PathBuf::from(OsString::from_vec(b"/tmp/\xff\xfe.exe".to_vec()));
        assert_eq!(round_trip(&path), path);
    }

    #[cfg(windows)]
    #[test]
    fn non_unicode_path_is_lossless() {
        use std::os::windows::ffi::OsStringExt;
        let path = PathBuf::from(OsString::from_wide(&[0x43, 0x3a, 0x5c, 0xd800]));
        assert_eq!(round_trip(&path), path);
    }
}
