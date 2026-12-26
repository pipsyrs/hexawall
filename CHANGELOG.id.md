# Catatan perubahan

Perubahan yang terasa oleh pengguna HexaWall. Versi bahasa Inggris ada di
[CHANGELOG.md](CHANGELOG.md).

## beta-0.2.0 - 2026-12-26

### Baru

- Proteksi real-time: unduhan baru, program yang dipasang, dan program yang dijalankan langsung diperiksa. Malware dihentikan lalu dikarantina, dan Anda mendapat notifikasi. File mencurigakan dilaporkan, atau ikut diblokir jika Anda mau
- Ikon tray: menutup jendela tidak menghentikan HexaWall, dan aplikasi bisa mulai tanpa jendela. Pindai cepat, periksa pembaruan, dan keluar ada di menunya
- Pemeriksaan kesehatan: saat komputer menyala dan menjalankan HexaWall, pindai cepat berjalan dan hasilnya muncul sebagai notifikasi desktop
- Versi baru dicari saat aplikasi dibuka dan setiap enam jam, dengan pemberitahuan jika ada. Pemasangannya juga bisa otomatis
- Setiap tindakan menampilkan bahwa prosesnya berjalan dan memberi tahu hasilnya
- Halaman Tentang
- Menjalankan HexaWall lagi akan membuka jendela yang sudah ada, bukan salinan kedua

### Berubah

- Penambang kripto, pencuri kata sandi, dan alat kendali jarak jauh kini dianggap berbahaya, bukan lagi mencurigakan
- File yang Anda pulihkan dari karantina dibiarkan oleh proteksi real-time

### Diperbaiki

- Pemeriksaan dan unduhan pembaruan gagal begitu satu permintaan hilang. Sekarang dicoba lagi sampai 25 detik, dengan pesan yang jelas jika GitHub tidak bisa dihubungi

### Batasan

- Proteksi real-time belum memakai driver. Reaksinya sesaat setelah file ditulis atau program dijalankan, jadi tidak bisa menahan program sebelum itu
- Program yang dipasang dengan hak administrator bisa dilaporkan, tetapi tidak bisa dikarantina
- Di Linux dengan Wayland, jendela tidak bisa diperkecil ke ikon tray, hanya bisa ditutup ke sana

## beta-0.1.0 - 2026-12-26

### Baru

- Aplikasi desktop dengan pindai cepat, pindai penuh, serta pindai file atau folder pilihan
- Deteksi lewat hash file yang dikenal, aturan YARA, dan nama file yang menyamar
- Aturan untuk serangan yang umum: web shell, reverse shell, unduhan tersembunyi, penambang kripto, pencuri kata sandi, dan program penghapus cadangan
- File sebesar apa pun diperiksa seluruhnya, termasuk isi arsip ZIP, 7z, TAR, GZIP, BZIP2, XZ, dan Zstandard, paket Debian, serta program yang mengekstrak dirinya sendiri
- File dibaca oleh proses terpisah dengan hak terbatas
- Karantina yang mengunci file terdeteksi, dengan pilihan pulihkan dan hapus permanen
- Pembersihan file sementara, cache browser, pratinjau gambar, laporan kerusakan, cache aplikasi, dan tempat sampah
- File terlindungi: kunci file dan folder penting agar tidak bisa diubah atau dihapus program lain
- Pilihan untuk jalan saat komputer menyala, dan bisa dalam keadaan diperkecil
- Tema terang dan gelap dengan warna pilihan Anda
- Bahasa Inggris dan Indonesia
- Pembaruan dari dalam aplikasi, dan tanda tangannya diperiksa sebelum dipasang
- Perintah `hexawall` untuk terminal dan skrip, dengan keluaran JSON

### Keterbatasan

- Belum punya database malware yang besar, jadi sebagian besar malware belum dikenali
- File RAR, CAB, dan RPM dilaporkan tidak terperiksa karena HexaWall belum bisa membukanya
- Di Windows dan macOS, malware yang sengaja mencari kunci file terlindungi bisa membukanya. Di Linux dibutuhkan kata sandi Anda
- File yang membutuhkan hak admin belum bisa dikarantina
- Paket belum ditandatangani untuk Windows dan macOS, jadi sistem bisa menampilkan peringatan
