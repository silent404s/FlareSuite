# FlareSuite — Unified Cloudflare & SEO Automation Suite

> **Dashboard Web Localhost Terpadu untuk Manajemen Domain, Cloudflare, SEO & Anti-Phishing**  
> Berjalan 100% lokal di browser dengan antarmuka **Collapsible Icon-Rail Sidebar** yang cepat, ringan, dan aman.

[![Platform](https://img.shields.io/badge/Platform-Localhost%20Web-blue.svg)](#)
[![Version](https://img.shields.io/badge/Version-v2.3.0-b91c1c.svg)](#)
[![Python](https://img.shields.io/badge/Python-3.10%2B-green.svg)](#)
[![Browser](https://img.shields.io/badge/Browser-Chrome%20%7C%20Edge%20%7C%20Firefox-success.svg)](#)

---

## Instalasi & Cara Menjalankan

### 1. Clone & Install Dependensi (Pertama Kali)
```bash
git clone https://github.com/silent404s/FlareSuite.git
cd FlareSuite
python -m pip install -r requirements.txt
```

### 2. Jalankan Dashboard (1-Klik)
- Klik dua kali **`run.bat`** (atau **`start_web.bat`**), atau jalankan via terminal:
  ```bash
  python main.py
  ```
- Browser akan otomatis membuka dashboard lokal di:
  ```text
  http://localhost:5080
  ```

---

## Modul Utama (Sidebar Navigasi)

### Manajemen Domain
1. **Redirect** *(Cloudflare 301 Permanent Redirects)*
   - Pasang pengalihan **301 statis** (*All Incoming Requests*, Apex, maupun Subdomain) secara single atau bulk lintas akun Cloudflare.
   - **Direct Live Check & Bypass Nawala (DoH):** Memeriksa status HTTP asli (`200 OK`, `301`, `Multiple >1x`) meskipun domain terblokir DNS ISP/Nawala.
   - **Kelola IP & Subdomain Cepat:** Klik **`CEK`** pada baris domain untuk melihat IP origin, ganti IP, atau tambah subdomain langsung dari tabel; klik nama domain di mana saja untuk langsung menyalin ke clipboard.
2. **Expired Domain** *(Multi-Registrar Portfolio & Expiry Monitor)*
   - Sinkronisasi per akun untuk GoDaddy, Spaceship, Namecheap, Dynadot, Domainesia, NameBright, serta upload manual CSV/Excel untuk Gname.
   - Pantau domain expired hari ini, ≤ 7 hari, ≤ 30 hari, ≤ 60 hari, dan yang sudah terlewat (format tanggal `dd/mm/yyyy`), pemetaan alias Nameserver Cloudflare, serta deteksi parkir registrar (`domaincontrol.com`).
3. **Pointer Domain** *(Bulk DNS, Zone Onboarding & SSL)*
   - Pointing **A Record apex (`@`)** + **CNAME `www`** (otomatis membersihkan konflik A/AAAA pada `www`), dukungan otomatis subdomain, Bulk Add Zones, Ekstrak Nameserver (klik-copy), dan Auto SSL **Flexible + Always Use HTTPS**.
   - Dilengkapi utilitas **Bulk Subdomain**, **Ganti IP Massal**, dan **Cek IP & Akun CF**.

### Inspeksi & Keamanan
4. **Redirect Checker** *(Single & Bulk Hop Tracer)*
   - Lacak rantai redirect hop-by-hop tanpa perlu login akun Cloudflare, dengan bypass Nawala (`::1` & HTTP `403/451/502/503` via DoH), pengelompokan `1x` / `Multiple (>1x)` / `Direct 200` / `Error`, dan ekspor CSV.
5. **Domain Radar** *(Google SERP `site:` Index Checker)*
   - Pengecekan massal status indeks Google (`INDEX` / `NO INDEX`) secara multi-threaded menggunakan headless Chromium + integrasi opsional **2Captcha**.
6. **Abuse Radar** *(Deteksi Abuse Registrar, Penyedia NS & Hosting)*
   - Identifikasi 3 lapis otomatis untuk domain phishing/tiruan brand: **Registrar** (RDAP + IANA ID), **Penyedia NS** (DoH + fallback RDAP IP untuk custom NS), dan **Penyedia Hosting / Server Origin** (RDAP IP + deteksi 0ms range IPv4 Cloudflare).
   - Dilengkapi link **Form Abuse resmi**, **Email Abuse** (klik-copy), shortcut **Google Safe Browsing / Microsoft SmartScreen / Netcraft**, **Export CSV**, serta **Generator Template Laporan Abuse** lengkap dengan pernyataan verifikasi kepemilikan brand.

### Sistem
7. **Pengaturan** — Kelola banyak akun Cloudflare (Custom API Token), tombol **Tes Izin Token**, serta konfigurasi 2Captcha.
8. **Log Update** — Pantau versi terbaru dari GitHub, catatan perubahan, riwayat commit, serta tombol **Update & Restart** otomatis tanpa menghapus `config.json` atau data lokal Anda.

---

## Pengaturan Custom API Token Cloudflare

FlareSuite menggunakan **1 Custom API Token per akun** dengan 5 izin berikut:

| No | Scope Izin Cloudflare | Kegunaan |
|---|---|---|
| 1 | `Zone -> DNS -> Edit` | Pointing IP, kelola DNS & subdomain |
| 2 | `Zone -> Single Redirect -> Edit` | Pasang & hapus aturan 301 Redirect |
| 3 | `Zone -> Zone -> Edit` | Sinkronisasi & tambah domain (Add Zone) |
| 4 | `Zone -> Zone Settings -> Edit` | Atur SSL Flexible & Always Use HTTPS |
| 5 | `Account -> Account Settings -> Read` | Membaca metadata akun Cloudflare |

Gunakan tombol **Tes Izin Token** di menu **Pengaturan** untuk memverifikasi kelima izin secara otomatis sebelum menyimpan.

---

## Struktur Folder

```text
FlareSuite/
├── config.json                # Kredensial lokal (private, diabaikan git)
├── config.json.example        # Template konfigurasi bersih
├── main.py                    # Entry point runner lokal
├── requirements.txt           # Daftar dependensi Python
├── run.bat / start_web.bat    # Shortcut 1-klik Windows
├── version.json               # Metadata versi & changelog (v2.3.0)
├── data/                      # Cache lokal & SQLite portfolio (private, diabaikan git)
├── src/
│   ├── abuse/                 # Engine RDAP/DoH & direktori abuse Registrar/NS/Hosting
│   ├── cloudflare/            # Klien API Cloudflare (DNS, Redirects, Zones, SSL, Validator)
│   ├── indexradar/            # Crawler Google SERP & 2Captcha
│   ├── portfolio/             # Database SQLite, Excel/CSV Importer & Adapter Registrar
│   ├── security/              # Session in-memory, SSRF Guard & Direct HTTP Live Tracer
│   ├── utils/                 # Error handling & audit logger
│   ├── config.py              # Konstanta konfigurasi sistem
│   └── config_manager.py      # Manajemen konfigurasi & atomic cache
└── web/
    ├── css/style.css          # Tema gelap Obsidian + Crimson & Collapsible Sidebar
    ├── js/main.js             # Controller antarmuka dashboard
    ├── index.html             # Halaman utama dashboard terpadu
    └── server.py              # Server HTTP Python lokal (Strict CSP & Exclusive Port)
```

---

## Keamanan & Privasi Lokal
- **100% Localhost (`127.0.0.1`):** Seluruh kredensial API Cloudflare, registrar, dan database disimpan lokal di PC Anda (`config.json` & `data/` masuk `.gitignore`).
- **Keamanan Web:** Dilengkapi **Strict CSP** (`script-src 'self'`), proteksi **CSRF**, **SSRF Guard** (termasuk pada redirect RDAP & DoH), sanitasi formula CSV, serta binding port eksklusif (`ExclusiveThreadingHTTPServer`).
