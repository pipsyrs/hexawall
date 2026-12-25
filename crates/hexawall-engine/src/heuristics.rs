use hexawall_core::{Detection, DetectionSource, Verdict};

/// Types that people open without expecting a program to run.
const DOCUMENT_EXTENSIONS: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "rtf", "txt", "csv", "jpg", "jpeg", "png",
    "gif", "mp3", "mp4",
];

/// `js`, `ps1`, and `lnk` are left out: names like `a.csv.js` and `a.txt.lnk` are normal.
const PROGRAM_EXTENSIONS: &[&str] = &[
    "exe", "scr", "com", "pif", "bat", "cmd", "vbs", "vbe", "jse", "wsf", "hta",
];

/// Heuristics alone never return more than `Suspicious`.
pub fn inspect(name: &str, data: &[u8]) -> Vec<Detection> {
    let name = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let mut parts = name.rsplit('.').map(|p| p.trim().to_ascii_lowercase());
    let last = parts.next().unwrap_or_default();
    let previous = parts.next().unwrap_or_default();

    let is_program = is_native_program(data);
    let has_program_extension = PROGRAM_EXTENSIONS.contains(&last.as_str());
    let mut found = Vec::new();

    if name.contains(is_direction_override) && (is_program || has_program_extension) {
        found.push(suspicious(
            "Heuristic_Reversed_Name",
            "A program whose name uses hidden characters to look like another file type",
        ));
    }
    if has_program_extension && DOCUMENT_EXTENSIONS.contains(&previous.as_str()) {
        found.push(suspicious(
            "Heuristic_Double_Extension",
            "A program named to look like a document",
        ));
    }
    if is_program && DOCUMENT_EXTENSIONS.contains(&last.as_str()) {
        found.push(suspicious(
            "Heuristic_Disguised_Program",
            "A program stored with a document extension",
        ));
    }
    found
}

fn suspicious(rule: &str, reason: &str) -> Detection {
    Detection {
        verdict: Verdict::Suspicious,
        source: DetectionSource::Heuristic,
        rule: rule.to_owned(),
        reason: reason.to_owned(),
        member: None,
    }
}

fn is_direction_override(c: char) -> bool {
    matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

pub fn is_native_program(data: &[u8]) -> bool {
    const MACH_O: [[u8; 4]; 4] = [
        [0xfe, 0xed, 0xfa, 0xce],
        [0xfe, 0xed, 0xfa, 0xcf],
        [0xce, 0xfa, 0xed, 0xfe],
        [0xcf, 0xfa, 0xed, 0xfe],
    ];
    data.starts_with(b"\x7fELF")
        || MACH_O.iter().any(|magic| data.starts_with(magic))
        || is_windows_program(data)
}

/// Text can start with "MZ" by chance, so the PE header must be present too.
fn is_windows_program(data: &[u8]) -> bool {
    if !data.starts_with(b"MZ") {
        return false;
    }
    data.get(0x3c..0x40)
        .and_then(|b| b.try_into().ok())
        .map(|b| u32::from_le_bytes(b) as usize)
        .and_then(|offset| data.get(offset..))
        .is_some_and(|rest| rest.starts_with(b"PE\0\0"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(name: &str, data: &[u8]) -> Vec<String> {
        inspect(name, data).into_iter().map(|d| d.rule).collect()
    }

    fn windows_program() -> Vec<u8> {
        let mut data = vec![0; 0x44];
        data[..2].copy_from_slice(b"MZ");
        data[0x3c] = 0x40;
        data[0x40..0x44].copy_from_slice(b"PE\0\0");
        data
    }

    #[test]
    fn flags_disguised_programs() {
        assert_eq!(
            rules("invoice.PDF.exe", b""),
            ["Heuristic_Double_Extension"]
        );
        assert_eq!(
            rules("photo.jpg", b"\x7fELF"),
            ["Heuristic_Disguised_Program"]
        );
        assert_eq!(
            rules("photo.jpg", &windows_program()),
            ["Heuristic_Disguised_Program"]
        );
        assert_eq!(
            rules("invoice\u{202e}fdp.exe", b""),
            ["Heuristic_Reversed_Name"]
        );
    }

    #[test]
    fn ignores_ordinary_files() {
        assert!(rules("setup.exe", &windows_program()).is_empty());
        assert!(rules("archive.tar.gz", b"").is_empty());
        assert!(rules("data.csv.js", b"").is_empty());
        assert!(rules("notes.txt", b"MZ is a country code").is_empty());
        assert!(rules("dir.pdf/run.exe", b"").is_empty());
        assert!(rules("", b"").is_empty());
    }

    #[test]
    fn hostile_pe_offset_is_safe() {
        let mut data = windows_program();
        data[0x3c..0x40].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(rules("photo.jpg", &data).is_empty());
    }
}
