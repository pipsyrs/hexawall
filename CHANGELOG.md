# Changelog

Changes that people using HexaWall will notice. The Indonesian version is in
[CHANGELOG.id.md](CHANGELOG.id.md).

## beta-0.2.0 - 2026-12-26

### New

- Real-time protection: new downloads, installed programs, and programs that start are checked right away. Malware is stopped and moved to quarantine, and you get a notification. Suspicious files are reported, or blocked too if you like
- Tray icon: closing the window keeps HexaWall running, and it can start without a window. Quick scan, update check, and quit are in its menu
- Health check: when the computer starts HexaWall, it runs a quick scan and shows the result as a desktop notification
- New versions are looked for at the start and every six hours, with an alert when there is one. They can also be installed automatically
- Every action shows that it is running and tells you how it ended
- About page
- Starting HexaWall again opens the running window instead of a second copy

### Changed

- Crypto miners, password stealers, and remote control implants now count as malicious instead of suspicious
- Files you restore from quarantine are left alone by real-time protection

### Fixed

- The update check and downloads failed as soon as one request got lost. They are now tried again for up to 25 seconds, with a clear message if GitHub cannot be reached

### Known limits

- Real-time protection has no driver yet. It reacts moments after a file is written or a program starts, and cannot hold a program back before that
- Programs installed with administrator rights can be reported, but not moved to quarantine
- On Linux with Wayland, windows cannot be minimized to the tray icon, only closed to it

## beta-0.1.0 - 2026-12-26

### New

- Desktop app with quick scan, full scan, and scans of chosen files or folders
- Detection by known file hash, YARA rules, and disguised file names
- Rules for typical attacks: web shells, reverse shells, hidden downloads, crypto miners, password stealers, and programs that delete backups
- Files of any size are checked completely, including inside ZIP, 7z, TAR, GZIP, BZIP2, XZ, and Zstandard archives, Debian packages, and self-extracting programs
- Files are read by a separate process with limited rights
- Quarantine that locks detected files away, with restore and permanent delete
- Cleanup of temporary files, browser caches, image previews, crash reports, app caches, and the trash
- Protected files: lock important files and folders so that programs cannot change or delete them
- Option to run when the computer starts, minimized if you like
- Light and dark themes with a color of your choice
- English and Indonesian
- Updates from inside the app, checked for a valid signature before they are installed
- `hexawall` command for terminals and scripts, with JSON output

### Known limits

- Has no large malware database yet, so most malware is not recognized
- RAR, CAB, and RPM files are reported as not checked, because HexaWall cannot open them
- On Windows and macOS, malware that looks for the lock on protected files can remove it. On Linux it needs your password
- Files that need administrator rights cannot be moved to quarantine yet
- Packages are not signed for Windows and macOS, so the system may show a warning
