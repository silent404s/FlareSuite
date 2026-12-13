# 🔥 FlareSuite — Unified Cloudflare & SEO Automation Suite

> **Sistem Web Localhost Terpadu (Tanpa Instalasi Software Berat di PC)**  
> Menggabungkan **FlareRedirect**, **FlarePilot**, dan **IndexRadar** ke dalam satu dashboard browser berkecepatan tinggi, aman, dan mudah digunakan.

[![Platform](https://img.shields.io/badge/Platform-Localhost%20Web-blue.svg)](#)
[![Version](https://img.shields.io/badge/Version-v2.3.0%20Web-orange.svg)](#)
[![Python](https://img.shields.io/badge/Python-3.10%20%7C%203.14-green.svg)](#)
[![Browser](https://img.shields.io/badge/Browser-Chrome%20%7C%20Edge%20%7C%20Firefox-success.svg)](#)

---

## 🚀 Cara Menjalankan (1-Klik)

Tidak perlu menginstall aplikasi GUI (.exe desktop) di PC Anda. Sistem berjalan **100% di browser**:

1. **Jalankan Skrip:**
   - Cukup klik dua kali file **`run.bat`** atau **`start_web.bat`**.
2. **Dashboard Otomatis Terbuka:**
   - Browser default Anda (Chrome/Edge/Firefox) akan langsung membuka alamat:
     ```text
     http://localhost:5080
     ```
   - *Catatan: Port default FlareSuite adalah 5080 (sehingga FlareRedirect asli tetap di port 5050 tanpa bentrok).*
3. **Selesai!** Dashboard siap digunakan.

---

## ✨ 6 Modul Utama Terpadu (Collapsible Icon-Rail Sidebar)

### 1. ⚡ FlareRedirect (301 Permanent Redirects Cloudflare)
* **Bulk & Single Redirect:** Pasang pengalihan 301 statis ke puluhan atau ratusan domain Cloudflare secara instan (dukungan *All Incoming Requests*, Apex, dan Subdomain).
* **Direct Live Checker (Bebas Error 403):** Pengujian status pengalihan langsung ke respons HTTP internet (200 OK, 301, 302), mendeteksi apakah pengalihan normal (1x) atau memiliki rantai redirect berganda (**>1x multiple redirects**).
* **Pencarian 0ms:** Filter dan cari nama domain via memori browser tanpa jeda loading.

### 2. 🔍 Redirect Checker (Pemeriksa Redirect Mandiri Bulk & Single)
* **Pemeriksaan Bebas Akun:** Memeriksa status redirect URL atau domain apa pun di internet tanpa perlu login atau terhubung ke akun Cloudflare.
* **Single & Bulk Trace:** Tempel 1 URL untuk cek instan, atau tempel ratusan URL/domain sekaligus untuk diperiksa secara paralel dengan multi-threaded engine berkecepatan tinggi.
* **Lacak Rantai Lompatan (Hop-by-Hop):** Mendeteksi seluruh rantai pengalihan dari awal hingga akhir, waktu respon (ms), dan deteksi loop redirect.
* **Kategori & Filter Cepat:** Mengelompokkan hasil ke dalam **Normal Redirect (1x)**, **⚠️ Multiple Redirect (>1x)**, **Direct (200 OK)**, dan **Error/Loop**.
* **Export & Salin:** Salin daftar URL tujuan akhir, salin domain bermasalah (>1x), serta unduh laporan CSV lengkap.

### 3. 🌐 Domain Portfolio (Multi-Registrar Inventory & Expiry Tracker)
* **Integrasi Multi-Registrar:** Mendukung GoDaddy, Spaceship, Namecheap, Dynadot, Domainesia, NameBright, Gname (via Excel/CSV), serta input manual.
* **Pemantauan Masa Aktif:** Statistik otomatis domain expired, akan expired dalam 7/30 hari, daftar favorit, dan penandaan *Drop (Won't Renew)*.
* **Bulk Search & Import/Export:** Pencarian massal domain hilang, impor Excel/CSV (`openpyxl`), serta ekspor CSV aman (anti-formula injection).

### 4. 🚀 FlarePilot (Bulk Domain & DNS Manager)
* **Point Domain IP:** Pasang atau update A Record (apex `@` dan `www`) ke IP tujuan secara massal. Mendukung format per-domain: `domain.com, 103.1.2.3` atau IP global serentak.
* **Cloudflare Proxy Toggle:** Aktifkan atau nonaktifkan proxy Cloudflare (Orange Cloud ☁️).
* **Bulk Add Zones:** Daftarkan banyak domain ke Cloudflare secara otomatis dalam 1 kali proses.
* **Auto SSL & HTTPS:** Otomatis mengatur enkripsi SSL ke **Flexible** dan mengaktifkan **Always Use HTTPS** di edge Cloudflare.
* **Ekstrak & Salin Nameservers:** Menampilkan chip nameserver Cloudflare (klik langsung copy) untuk setiap domain.
* **Bulk Subdomain, Ganti IP Massal & Cek IP Akun CF:** Buat A-Record subdomain massal (dengan Quick Prefix Generator), update IPv4 domain/subdomain lintas akun Cloudflare, serta cek IP Publik & IP Origin CF secara paralel.

### 5. 🎯 IndexRadar (Google SERP Index Checker)
* **Pengecekan Massal `site:domain.com`:** Menguji status pengindeksan domain pada Google Search menggunakan engine headless Chromium anti-detection secara multi-threaded.
* **Auto-Solve CAPTCHA:** Terhubung langsung dengan 2Captcha untuk menyelesaikan reCAPTCHA Google secara otomatis.
* **Filter & Salin Cepat:** Salin hanya domain yang **INDEX** atau hanya domain yang **NO INDEX** dengan 1 tombol.
* **Export CSV:** Unduh laporan hasil pengecekan dalam format CSV berstandar UTF-8 BOM.

### 6. 🛡️ Abuse Radar (Deteksi Abuse Registrar, Penyedia NS & Hosting)
* **Deteksi 3 Lapis Otomatis (RDAP + DoH):** Memetakan **Registrar** (IANA ID, tanggal daftar, Form & Email Abuse), **Penyedia NS** (Cloudflare, GoDaddy, Namecheap, AWS, DigitalOcean, Hostinger, dll. + fallback RDAP IP untuk custom NS), dan **Penyedia Hosting / Server Origin** (RDAP IP + deteksi 0ms range IPv4 Cloudflare).
* **Template Laporan Siap Kirim:** Generator teks laporan abuse profesional lengkap dengan bagian verifikasi kepemilikan brand & penjelasan WHOIS Privacy, plus shortcut ke Google Safe Browsing, Microsoft SmartScreen, dan Netcraft.

---

## 🔑 Pengaturan Akun: Pilihan 2 (Custom API Token)

Sistem baru menggunakan **1 Custom API Token per akun** untuk menangani seluruh fitur (DNS, Redirect Rules, Zone Onboarding, dan SSL).

### Izin yang Diperlukan pada Custom Token Cloudflare:
1. `Zone -> DNS -> Edit` *(Pointing IP & kelola DNS FlarePilot)*
2. `Zone -> Single Redirect -> Edit` *(Aturan 301 Redirect Rules FlareRedirect)*
3. `Zone -> Zone -> Edit` *(Daftar & tambah domain baru)*
4. `Zone -> Zone Settings -> Edit` *(Flexible SSL & Always Use HTTPS)*
5. `Account -> Account Settings -> Read` *(Membaca metadata akun)*

> **Fitur "Tes Izin Token":** Di tab **Akun & Pengaturan**, Anda cukup menempelkan token baru dan klik **"🔍 Tes Izin Token"**. Sistem akan langsung mengecek kelima izin di atas dan memberi tanda centang hijau jika sudah lengkap.

---

## 📁 Struktur Folder FlareSuite

```text
FlareSuite/
├── config.json                # Kredensial akun lokal (private, diabaikan git)
├── config.json.example        # Template konfigurasi bersih
├── main.py                    # Entry point runner lokal
├── requirements.txt           # Pustaka Python runtime
├── run.bat                    # Skrip 1-klik runner utama
├── start_web.bat              # Skrip shortcut runner
├── version.json               # Versi sistem & changelog (v2.3.0)
├── data/
│   ├── domains_cache.json     # Cache domain Cloudflare lokal (private)
│   ├── portfolio.db           # Database SQLite Domain Portfolio (private)
│   └── portfolio_cache.json   # Snapshot JSON publik portofolio
├── src/
│   ├── cloudflare/            # Mesin API Cloudflare (DNS, Redirects, Zones, SSL, Validator)
│   ├── indexradar/            # Mesin Crawler Google SERP & 2Captcha
│   ├── portfolio/             # SQLite DB, Excel/CSV Importer & Adapter Multi-Registrar
│   ├── security/              # Session in-memory, SSRF Guard & Direct HTTP Live Tracer
│   ├── utils/                 # Error handling & audit logger
│   ├── config.py              # Konfigurasi sistem dasar
│   └── config_manager.py      # Manajemen konfigurasi & atomic cache
├── tests/                     # Automated pytest security & regression test suite
└── web/
    ├── css/
    │   └── style.css          # Desain antarmuka Dark DevTools (#8b0000 Crimson)
    ├── js/
    │   └── main.js            # Controller dashboard frontend
    ├── index.html             # Tampilan dashboard browser terpadu
    └── server.py              # Server HTTP Python lokal multithreaded
```

---

## 🧪 Menjalankan Automated Tests

```bash
cd FlareSuite
python -m pytest -v
```
