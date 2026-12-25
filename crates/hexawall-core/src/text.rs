/// Escapes characters that could forge terminal output or disguise a file name.
pub fn escape_untrusted(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_control() || is_invisible_format(c) {
            out.extend(c.escape_unicode());
        } else {
            out.push(c);
        }
    }
    out
}

fn is_invisible_format(c: char) -> bool {
    matches!(c,
        '\u{061c}'
        | '\u{200b}'..='\u{200f}'
        | '\u{2028}'..='\u{202e}'
        | '\u{2060}'..='\u{2069}'
        | '\u{feff}')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_terminal_sequences_and_bidi() {
        assert_eq!(escape_untrusted("a\u{1b}[2Jb"), "a\\u{1b}[2Jb");
        assert_eq!(escape_untrusted("x\u{202e}fdp.exe"), "x\\u{202e}fdp.exe");
        assert_eq!(escape_untrusted("line\nbreak"), "line\\u{a}break");
    }

    #[test]
    fn keeps_normal_text() {
        assert_eq!(
            escape_untrusted("/tmp/laporan é 日本.pdf"),
            "/tmp/laporan é 日本.pdf"
        );
    }
}
