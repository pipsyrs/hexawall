//! Length-prefixed JSON messages between HexaWall processes.

use std::io::{self, Read, Write};

use hexawall_core::{FileReport, IssueKind, Limits, WirePath};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

pub const PROTOCOL_VERSION: u32 = 1;
pub const MAX_FRAME: usize = 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    #[error("i/o error: {0}")]
    Io(#[from] io::Error),
    #[error("message of {0} bytes exceeds the limit")]
    TooLarge(usize),
    #[error("invalid message: {0}")]
    Invalid(#[from] serde_json::Error),
}

/// First message sent to a worker. It fixes the worker's only task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "task", rename_all = "snake_case")]
pub enum WorkerTask {
    Walk {
        protocol: u32,
        roots: Vec<WirePath>,
        exclusions: Vec<WirePath>,
    },
    Scan {
        protocol: u32,
        limits: Limits,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanFile {
    pub path: WirePath,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum WorkerEvent {
    Ready {
        protocol: u32,
        /// False when the operating system could not apply every restriction.
        sandboxed: bool,
    },
    Found {
        path: WirePath,
    },
    WalkIssue {
        path: Option<WirePath>,
        kind: IssueKind,
    },
    WalkDone,
    Report {
        report: FileReport,
    },
}

pub fn write_frame<T: Serialize>(writer: &mut impl Write, message: &T) -> Result<(), FrameError> {
    let body = serde_json::to_vec(message)?;
    let length = u32::try_from(body.len())
        .ok()
        .filter(|_| body.len() <= MAX_FRAME)
        .ok_or(FrameError::TooLarge(body.len()))?;
    writer.write_all(&length.to_le_bytes())?;
    writer.write_all(&body)?;
    Ok(())
}

/// Returns `None` when the other side closed the stream between messages.
pub fn read_frame<T: DeserializeOwned>(reader: &mut impl Read) -> Result<Option<T>, FrameError> {
    let mut header = [0u8; 4];
    let first = loop {
        match reader.read(&mut header) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            other => break other?,
        }
    };
    if first == 0 {
        return Ok(None);
    }
    reader.read_exact(&mut header[first..])?;

    let length = u32::from_le_bytes(header) as usize;
    if length > MAX_FRAME {
        return Err(FrameError::TooLarge(length));
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body)?;
    Ok(Some(serde_json::from_slice(&body)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn round_trip_then_end_of_stream() {
        let event = WorkerEvent::Found {
            path: WirePath::Text("/tmp/a".into()),
        };
        let mut buffer = Vec::new();
        write_frame(&mut buffer, &event).unwrap();
        let mut reader = buffer.as_slice();
        assert_eq!(read_frame(&mut reader).unwrap(), Some(event));
        assert_eq!(read_frame::<WorkerEvent>(&mut reader).unwrap(), None);
    }

    #[test]
    fn oversized_header_is_rejected_before_allocation() {
        let mut reader: &[u8] = &u32::MAX.to_le_bytes();
        assert!(matches!(
            read_frame::<WorkerEvent>(&mut reader),
            Err(FrameError::TooLarge(_))
        ));
    }

    #[test]
    fn truncated_message_is_an_error() {
        let mut reader: &[u8] = &[10, 0, 0, 0, b'{'];
        assert!(matches!(
            read_frame::<WorkerEvent>(&mut reader),
            Err(FrameError::Io(_))
        ));
    }

    proptest! {
        #[test]
        fn random_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = read_frame::<WorkerEvent>(&mut bytes.as_slice());
            let _ = read_frame::<WorkerTask>(&mut bytes.as_slice());
        }
    }
}
