# WA Enteng

Jujur aja, makin ke sini WhatsApp Desktop (atau buka WhatsApp Web di browser) rasanya makin nggak masuk akal beratnya. Baru buka bentar di laptop, RAM langsung kesedot ratusan MB sampai tembus 1 GB-an, kipas laptop mulai berisik, pindah-pindah chat kerasa patah-patah—padahal cuma mau bales chat sama kirim file.

Akhirnya nyari cara biar punya client WhatsApp di laptop yang beneran enteng (tanpa ngebundel Chromium/WebView gede), tapi tampilannya tetap familiar dan data pribadi nggak berceceran di disk. Repo ini hasil oprek dari [ZapFast](https://github.com/crmne/zapfast) yang disesuaikan buat laptop spek pas-pasan dan ditambah pengamanan lokal.

## Apa yang diubah di sini

- **Lebih ramping & hemat resource:** profil release di-set ke `opt-level = "z"`, batas cache SQLite (`cache_size` 1 MiB, `temp_store = FILE`), dan fitur auto-update bawaan upstream dimatikan supaya nggak jalanin check/download di background.
- **Tampilan dibikin mirip WA biasa:** lebar daftar chat default 320px, header lebih tegas, dan jarak composer dirapikan.
- **Enkripsi lokal at-rest (AES-256-GCM):**
  - `session.db` disegel ke `session.db.enc` setiap aplikasi ditutup bersih dan dibuka lagi saat jalan, dengan kunci per akun disimpan di OS keyring (`windows-native-keyring-store` / `keyring-core`) dan dibersihkan dari RAM pakai `zeroize`.
  - Media cache (`.jpg`, `.jpeg`, `.png`, `.ogg`, `.opus`, `.m4a`, `.mp3`, `.wav`) dienkripsi di disk dan didekripsi saat mau ditampilkan/diputar. Kalau pilih **Save As**, file otomatis didekripsi ke folder tujuan.
- **Perlindungan tambahan di desktop:**
  - Dialog konfirmasi kalau ada link eksternal mencurigakan (`http://`, domain punycode `xn--`, atau format `user@host`).
  - **Screen capture shield** di Windows (`SetWindowDisplayAffinity` / `WDA_EXCLUDEFROMCAPTURE`) biar jendela nggak ikut ketangkap screenshot atau screen recording.
  - **Auto-clear clipboard** setelah menyalin teks atau gambar (default 30 detik, bisa diatur di **Settings -> Privacy**).

## Cara build (Windows)

Pastikan sudah install Rust toolchain, CMake, dan Perl (dibutuhkan untuk build `openssl-sys` / `sqlcipher` di Windows):

```powershell
cargo build --release --locked
```

Hasil binary ada di `target\release\zapfast.exe`. Untuk jalanin test:

```powershell
cargo test --locked --all-targets
```

## Credits & Acknowledgements

Proyek ini bukan ditulis dari nol—hampir seluruh fondasi client, UI, sinkronisasi pesan, dan arsitekturnya berasal dari karya orang lain. Terima kasih banyak untuk:

- **[crmne/zapfast](https://github.com/crmne/zapfast)** — base project utama yang jadi fondasi seluruh aplikasi ini.
- **[oxidezap/whatsapp-rust](https://github.com/oxidezap/whatsapp-rust)** — implementasi protokol WhatsApp multi-device di Rust.
- **[egui](https://www.egui.rs)** & **[fastframe](https://fastframe.dev)** — UI toolkit dan native desktop frame.
- **[ring](https://github.com/briansmith/ring)**, **SQLCipher**, **rustls**, **keyring-core**, dan **zeroize** — fondasi kriptografi dan penyimpanan kunci OS.
- **[Inter](https://rsms.me/inter/)**, **Noto Color Emoji**, **[Lucide](https://lucide.dev)** (ikon & doodle wallpaper), serta suara notifikasi dari **[Pidgin](https://pidgin.im)** (GPL-2.0, lihat `assets/sounds/`).

## Catatan

Ini adalah unofficial WhatsApp client dan tidak berafiliasi dengan WhatsApp maupun Meta. Pemakaian client tidak resmi tetap memiliki risiko terhadap aturan layanan WhatsApp—gunakan dengan risiko sendiri.

Lisensi mengikuti upstream: [MIT License](LICENSE).
