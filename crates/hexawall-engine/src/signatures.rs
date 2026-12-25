use hexawall_core::{Detection, DetectionSource, Limits, Verdict};
use yara_x::{Compiler, MetaValue, Rules, ScanResults};

use crate::{HashList, HashListError, Session};

/// Stored scrambled by build.rs, because other antivirus products would react
/// to the malware strings in our own program.
const BUILTIN_RULES: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/rules.bin"));
const SCRAMBLE: u8 = 0xa5;

/// SHA-256 of the 68-byte EICAR test file.
const BUILTIN_HASHES: [u8; 32] = [
    0x27, 0x5a, 0x02, 0x1b, 0xbf, 0xb6, 0x48, 0x9e, 0x54, 0xd4, 0x71, 0x89, 0x9f, 0x7d, 0xb9, 0xd1,
    0x66, 0x3f, 0xc6, 0x95, 0xec, 0x2f, 0xe2, 0xa2, 0xc4, 0x53, 0x8a, 0xab, 0xf6, 0x51, 0xfd, 0x0f,
];

#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    #[error("invalid detection rule: {0}")]
    Rules(String),
    #[error(transparent)]
    Hashes(#[from] HashListError),
}

/// Loaded signatures, shared by any number of sessions.
pub struct Engine {
    pub(crate) hashes: HashList,
    pub(crate) rules: Rules,
}

impl Engine {
    pub fn builtin() -> Result<Self, EngineError> {
        let rules: Vec<u8> = BUILTIN_RULES.iter().map(|b| b ^ SCRAMBLE).collect();
        let rules = String::from_utf8(rules).map_err(|e| EngineError::Rules(e.to_string()))?;
        Self::new(&rules, &BUILTIN_HASHES)
    }

    pub fn new(rules: &str, hashes: &[u8]) -> Result<Self, EngineError> {
        let mut compiler = Compiler::new();
        compiler
            .add_source(rules)
            .map_err(|e| EngineError::Rules(e.to_string()))?;
        Ok(Self {
            hashes: HashList::from_bytes(hashes)?,
            rules: compiler.build(),
        })
    }

    pub fn session(&self, limits: Limits) -> Session<'_> {
        Session::new(self, limits)
    }
}

pub(crate) fn detections(results: &ScanResults<'_, '_>) -> Vec<Detection> {
    results
        .matching_rules()
        .map(|rule| {
            // Only rules explicitly marked as reliable may call a file malicious.
            let mut verdict = Verdict::Suspicious;
            let mut reason = String::new();
            for (key, value) in rule.metadata() {
                match (key, value) {
                    ("confidence", MetaValue::String("high")) => verdict = Verdict::Malicious,
                    ("description", MetaValue::String(text)) => {
                        reason = text.chars().take(256).collect();
                    }
                    _ => {}
                }
            }
            Detection {
                verdict,
                source: DetectionSource::Yara,
                rule: rule.identifier().to_owned(),
                reason,
                member: None,
            }
        })
        .collect()
}
