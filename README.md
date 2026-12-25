<p align="center"><img src="assets/icons/128x128.png" alt="HexaWall logo" width="96"></p>

# HexaWall

A free and open source malware scanner for Linux, Windows, and macOS, written in Rust.

> **Early beta.** HexaWall currently recognizes the EICAR test file, disguised programs, and common attack scripts, but not most malware. **It is not ready to protect your computer.** Keep your antivirus on.

## What it can do

- Desktop app and terminal command
- Quick scan, full scan, or chosen files and folders, with no limit on file size
- Looks inside ZIP, 7z, TAR, GZIP, BZIP2, XZ, and Zstandard archives, Debian packages, and self-extracting programs
- Detects threats with SHA-256 hashes, YARA-X rules, and file name heuristics
- Quarantine: detected files are locked away so they cannot run, and can be restored or permanently deleted
- Cleanup of temporary files, caches, and the trash
- Protected files: lock important folders so that other programs cannot change or delete them
- Runs when the computer starts, minimized if you like
- Reads files in a separate process with limited rights
- Light and dark themes, a color of your choice, text size, and a list of places to skip
- English (default) and Indonesian
- Updates from inside the app, with a [changelog](CHANGELOG.md)

Not available yet: scheduled scans, signature updates, and real-time protection. See the [roadmap](#roadmap).

## Install

Downloads will be available on [GitHub Releases](https://github.com/pipsyrs/hexawall/releases).

| System | File |
|---|---|
| Debian, Ubuntu | `.deb` |
| Fedora | `.rpm` |
| Windows 10 and 11 | `-setup.exe` |
| macOS 13 or later | `.dmg` |

The packages are not signed for Windows and macOS yet, so your system may show a warning. Compare the file with `SHA256SUMS` before you open it. On macOS, allow the app with:

```bash
xattr -dr com.apple.quarantine /Applications/HexaWall.app
```

## Use it in the terminal

```bash
hexawall scan ~/Downloads
hexawall scan . --exclude ./target --verbose
hexawall scan /srv/data --json > result.json
hexawall scan ~/Downloads --quarantine
hexawall quarantine list
hexawall quarantine restore <ID> [--to <FOLDER>]
hexawall quarantine delete <ID>
```

| Option | What it does |
|---|---|
| `--json` | Prints the result as one JSON document |
| `-v`, `--verbose` | Also lists files that could not be checked |
| `--quarantine` | Moves malicious files to quarantine. Suspicious files are only reported |
| `--exclude <PATH>` | Skips a file or folder, can be repeated |
| `--jobs <N>` | Number of files scanned at once (default: number of CPUs, at most 4) |
| `--lang <id\|en>` | Language of the output (default: `en`) |

| Exit code | Meaning |
|---|---|
| `0` | No threats |
| `1` | Threats or suspicious files were found |
| `2` | Error, or some files could not be checked |

Files are only moved when you ask for it. The desktop app uses the internet only to check for and download updates, and the automatic check can be turned off.

## Build from source

You need [Rust](https://rustup.rs), [Node.js](https://nodejs.org) 24 or later, and the [Tauri prerequisites](https://v2.tauri.app/start/prerequisites/).

```bash
make app                   # open the desktop app
make demo                  # open the app and scan test files
make scan DIR=~/Downloads  # scan in the terminal
make check                 # format, lint, and all tests
```

Everything runs from the project folder, without installing the app. Run `make` for the full list.

## Roadmap

1. **Phase 0:** foundation and CLI (done)
2. **Phase 1:** desktop app and quarantine (available), scheduled scans, and signature updates
3. **Phase 2:** real-time protection on Linux
4. **Phase 3:** monitoring of new files on Windows and macOS

## License

[MIT](LICENSE)
