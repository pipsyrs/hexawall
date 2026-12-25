<p align="center"><img src="assets/icons/128x128.png" alt="Logo HexaWall" width="96"></p>

# HexaWall

Pemindai malware gratis dan open source untuk Linux, Windows, dan macOS, ditulis dengan Rust.

> **Beta awal.** HexaWall saat ini mengenali file uji EICAR, program yang menyamar, dan skrip serangan yang umum, tetapi belum sebagian besar malware. **Belum bisa dipakai sebagai perlindungan.** Tetap gunakan antivirus Anda.

## Yang sudah bisa

- Aplikasi desktop dan perintah terminal
- Pindai cepat, pindai penuh, atau file dan folder pilihan, tanpa batas ukuran file
- Memeriksa isi ZIP, 7z, TAR, GZIP, BZIP2, XZ, Zstandard, paket Debian, dan program yang mengekstrak dirinya sendiri
- Mendeteksi dengan hash SHA-256, aturan YARA-X, dan heuristik nama file
- Karantina: file yang terdeteksi dikunci agar tidak bisa dijalankan, lalu bisa dipulihkan atau dihapus permanen
- Pembersihan file sementara, cache, dan tempat sampah
- File terlindungi: folder penting dikunci agar tidak bisa diubah atau dihapus program lain
- Jalan saat komputer menyala, bisa dalam keadaan diperkecil
- Membaca file di proses terpisah dengan hak terbatas
- Tema terang dan gelap, warna pilihan sendiri, ukuran teks, serta daftar yang dilewati
- Bahasa Inggris (bawaan) dan Indonesia
- Pembaruan dari dalam aplikasi, dengan [catatan perubahan](CHANGELOG.id.md)

Belum ada: jadwal, pembaruan signature, dan proteksi real-time. Lihat [rencana](#rencana).

## Pasang

Unduhan akan tersedia di [GitHub Releases](https://github.com/pipsyrs/hexawall/releases).

| Sistem | File |
|---|---|
| Debian, Ubuntu | `.deb` |
| Fedora | `.rpm` |
| Windows 10 dan 11 | `-setup.exe` |
| macOS 13 ke atas | `.dmg` |

Paket belum ditandatangani untuk Windows dan macOS, jadi sistem bisa menampilkan peringatan. Cocokkan file dengan `SHA256SUMS` sebelum membukanya. Di macOS, izinkan aplikasi dengan:

```bash
xattr -dr com.apple.quarantine /Applications/HexaWall.app
```

## Pakai lewat terminal

```bash
hexawall scan ~/Downloads
hexawall scan . --exclude ./target --verbose
hexawall scan /srv/data --json > hasil.json
hexawall scan ~/Downloads --quarantine
hexawall quarantine list
hexawall quarantine restore <ID> [--to <FOLDER>]
hexawall quarantine delete <ID>
```

| Opsi | Fungsi |
|---|---|
| `--json` | Hasil sebagai satu dokumen JSON |
| `-v`, `--verbose` | Tampilkan juga file yang tidak bisa diperiksa |
| `--quarantine` | Pindahkan file berbahaya ke karantina. File mencurigakan hanya dilaporkan |
| `--exclude <PATH>` | Lewati file atau folder, bisa diulang |
| `--jobs <N>` | Jumlah file yang dipindai bersamaan (bawaan: jumlah CPU, maksimal 4) |
| `--lang <id\|en>` | Bahasa hasil (bawaan: `en`) |

| Kode keluar | Arti |
|---|---|
| `0` | Tidak ada ancaman |
| `1` | Ancaman atau file mencurigakan ditemukan |
| `2` | Galat, atau sebagian file tidak terperiksa |

File hanya dipindahkan jika Anda memintanya. Aplikasi desktop hanya memakai internet untuk memeriksa dan mengunduh pembaruan, dan pemeriksaan otomatisnya bisa dimatikan.

## Bangun dari sumber

Butuh [Rust](https://rustup.rs), [Node.js](https://nodejs.org) 24 atau lebih baru, dan [prasyarat Tauri](https://v2.tauri.app/start/prerequisites/).

```bash
make app                   # buka aplikasi desktop
make demo                  # buka aplikasi dan pindai file uji
make scan DIR=~/Downloads  # pindai lewat terminal
make check                 # format, lint, dan semua uji
```

Semua perintah berjalan dari folder proyek, tanpa memasang aplikasi. Jalankan `make` untuk melihat daftar lengkap.

## Rencana

1. **Fase 0:** fondasi dan CLI (selesai)
2. **Fase 1:** aplikasi desktop dan karantina (sudah ada), jadwal, dan pembaruan signature
3. **Fase 2:** proteksi real-time di Linux
4. **Fase 3:** pemantauan file baru di Windows dan macOS

## Lisensi

[GPL-3.0-or-later](LICENSE)
