//! Starts the app when the user signs in, the way each system expects it.

use std::io;
use std::path::{Path, PathBuf};

/// Tells the app that the system started it, not the user.
pub const AUTOSTART: &str = "--autostart";
/// Tells the app that nobody asked for its window.
pub const MINIMIZED: &str = "--minimized";

fn options(minimized: bool) -> &'static [&'static str] {
    if minimized {
        &[AUTOSTART, MINIMIZED]
    } else {
        &[AUTOSTART]
    }
}

/// `home` is the user's home folder.
pub fn set_autostart(home: &Path, enabled: bool, minimized: bool) -> io::Result<()> {
    if enabled {
        os::enable(home, &program()?, minimized)
    } else {
        os::disable(home)
    }
}

/// What the system will really do, even if it was changed outside the app.
pub fn is_autostart(home: &Path) -> bool {
    os::is_enabled(home)
}

/// An AppImage runs from a temporary folder, so its own path would not last.
fn program() -> io::Result<PathBuf> {
    match std::env::var_os("APPIMAGE") {
        Some(image) if cfg!(target_os = "linux") => Ok(image.into()),
        _ => std::env::current_exe(),
    }
}

#[cfg(unix)]
fn write(file: &Path, text: &str) -> io::Result<()> {
    if let Some(folder) = file.parent() {
        std::fs::create_dir_all(folder)?;
    }
    std::fs::write(file, text)
}

#[cfg(unix)]
fn remove(file: &Path) -> io::Result<()> {
    match std::fs::remove_file(file) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
mod os {
    use std::io;
    use std::path::{Path, PathBuf};

    use super::{options, remove, write};

    fn file(home: &Path) -> PathBuf {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|folder| folder.is_absolute())
            .unwrap_or_else(|| home.join(".config"))
            .join("autostart/io.github.pipsyrs.hexawall.desktop")
    }

    pub fn enable(home: &Path, program: &Path, minimized: bool) -> io::Result<()> {
        write(&file(home), &entry(program, minimized)?)
    }

    pub fn disable(home: &Path) -> io::Result<()> {
        remove(&file(home))
    }

    pub fn is_enabled(home: &Path) -> bool {
        std::fs::read_to_string(file(home))
            // Desktops switch an entry off this way instead of deleting it.
            .is_ok_and(|text| {
                !text
                    .lines()
                    .any(|line| line == "Hidden=true" || line == "X-GNOME-Autostart-enabled=false")
            })
    }

    pub(super) fn entry(program: &Path, minimized: bool) -> io::Result<String> {
        let unusable = || io::Error::new(io::ErrorKind::InvalidInput, "unusable program path");
        let program = program.to_str().ok_or_else(unusable)?;
        if program.contains(char::is_control) {
            return Err(unusable());
        }
        // Quoted once for the command line, then once more for the file.
        let mut quoted = String::new();
        for c in program.chars() {
            match c {
                '"' | '`' | '$' => quoted.extend(['\\', '\\', c]),
                '\\' => quoted.push_str(r"\\\\"),
                '%' => quoted.push_str("%%"),
                _ => quoted.push(c),
            }
        }
        let options = options(minimized).join(" ");
        Ok(format!(
            "[Desktop Entry]\nType=Application\nName=HexaWall\nExec=\"{quoted}\" {options}\nTerminal=false\n"
        ))
    }
}

#[cfg(target_os = "macos")]
mod os {
    use std::io;
    use std::path::{Path, PathBuf};

    use super::{options, remove, write};

    const LABEL: &str = "io.github.pipsyrs.hexawall";

    fn file(home: &Path) -> PathBuf {
        home.join(format!("Library/LaunchAgents/{LABEL}.plist"))
    }

    pub fn enable(home: &Path, program: &Path, minimized: bool) -> io::Result<()> {
        let program = program
            .to_str()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "unusable program path"))?
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;");
        let options: String = options(minimized)
            .iter()
            .map(|option| format!("<string>{option}</string>"))
            .collect();
        let text = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>{LABEL}</string>
  <key>ProgramArguments</key><array><string>{program}</string>{options}</array>
  <key>RunAtLoad</key><true/>
</dict>
</plist>
"#
        );
        write(&file(home), &text)
    }

    pub fn disable(home: &Path) -> io::Result<()> {
        remove(&file(home))
    }

    pub fn is_enabled(home: &Path) -> bool {
        file(home).exists()
    }
}

#[cfg(windows)]
mod os {
    use std::io;
    use std::path::Path;

    use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, WIN32_ERROR};
    use windows::Win32::System::Registry::{
        HKEY_CURRENT_USER, REG_SZ, RRF_RT_REG_SZ, RegDeleteKeyValueW, RegGetValueW, RegSetKeyValueW,
    };
    use windows::core::{PCWSTR, w};

    use super::options;

    const KEY: PCWSTR = w!(r"Software\Microsoft\Windows\CurrentVersion\Run");
    const NAME: PCWSTR = w!("HexaWall");

    fn check(result: WIN32_ERROR) -> io::Result<()> {
        result.ok().map_err(io::Error::from)
    }

    pub fn enable(_: &Path, program: &Path, minimized: bool) -> io::Result<()> {
        use std::os::windows::ffi::OsStrExt;

        let mut command = std::ffi::OsString::from("\"");
        command.push(program);
        command.push("\"");
        for option in options(minimized) {
            command.push(" ");
            command.push(option);
        }
        let text: Vec<u16> = command.encode_wide().chain([0]).collect();
        let size = size_of_val(text.as_slice()) as u32;
        // SAFETY: the names are constant C strings, and `text` holds `size`
        // bytes, ends with a null, and outlives the call.
        check(unsafe {
            RegSetKeyValueW(
                HKEY_CURRENT_USER,
                KEY,
                NAME,
                REG_SZ.0,
                Some(text.as_ptr().cast()),
                size,
            )
        })
    }

    pub fn disable(_: &Path) -> io::Result<()> {
        // SAFETY: the names are constant C strings.
        match unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, KEY, NAME) } {
            ERROR_FILE_NOT_FOUND => Ok(()),
            result => check(result),
        }
    }

    pub fn is_enabled(_: &Path) -> bool {
        // SAFETY: the names are constant C strings, and no value is requested.
        unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                KEY,
                NAME,
                RRF_RT_REG_SZ,
                None,
                None,
                None,
            )
        }
        .is_ok()
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn entry_can_be_switched_on_and_off() {
        let home = tempfile::tempdir().unwrap();
        // Another folder may be set for the whole session.
        if std::env::var_os("XDG_CONFIG_HOME").is_some() {
            return;
        }
        let file = home
            .path()
            .join(".config/autostart/io.github.pipsyrs.hexawall.desktop");
        assert!(!is_autostart(home.path()));
        set_autostart(home.path(), false, false).unwrap();
        set_autostart(home.path(), true, true).unwrap();
        assert!(is_autostart(home.path()));
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(text.contains("\" --autostart --minimized\n"), "{text}");
        std::fs::write(&file, format!("{text}Hidden=true\n")).unwrap();
        assert!(!is_autostart(home.path()));
        set_autostart(home.path(), false, true).unwrap();
        assert!(!file.exists());
    }

    #[test]
    fn unusual_program_paths_are_quoted() {
        let line = |path: &str| {
            let text = os::entry(Path::new(path), false).unwrap();
            text.lines()
                .find(|line| line.starts_with("Exec="))
                .unwrap()
                .to_owned()
        };
        assert_eq!(
            line("/opt/Hexa Wall/app"),
            r#"Exec="/opt/Hexa Wall/app" --autostart"#
        );
        assert_eq!(line(r#"/a"$b%c"#), r#"Exec="/a\\"\\$b%%c" --autostart"#);
        assert!(os::entry(Path::new("/a\nExec=evil"), false).is_err());
    }
}
