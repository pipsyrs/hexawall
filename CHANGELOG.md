# Changelog

Changes that people using HexaWall will notice. The Indonesian version is in
[CHANGELOG.id.md](CHANGELOG.id.md).

## beta-0.1.0 - 2026-12-25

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
