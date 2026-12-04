# HomeLAB Mesh Kit

Kit infrastruktur jaringan mesh terdistribusi yang ringan, *manageable*, aman (*Zero-Trust*), dan hemat daya untuk perangkat kecil **Headless Ubuntu / Raspberry Pi (ARM64/AMD64)** serta **PC / Laptop Windows**.

Repo ini dirancang **100% bebas rahasia (*zero-secret*)**: tidak ada alamat IP pribadi, domain, *credential*, maupun daftar layanan internal yang tersimpan di dalam repositori. Siapa pun dapat menggunakannya untuk:
1. **Bergabung ke jaringan Mesh Admin** menggunakan **1 perintah otomatis** yang wajib melalui **Invite Token sekali pakai** + **Otorisasi (Approve/Reject) langsung di Control Center Admin**.
2. **Membangun HomeLAB Mesh Control Center mandiri** di server Linux / Raspberry Pi milik sendiri.

---

## Arsitektur Singkat

```text
[Device Baru: Ubuntu / Raspi / Windows]
   │  1) Jalankan 1 perintah (install.sh / install.ps1) + Invite Token
   ▼
[Generate Identitas Kriptografi (ED25519 / SHA-256 Fingerprint)]
   │  2) Kirim permintaan enrollment ke Control Center (status: PENDING)
   ▼
[Control Center Admin (:9443, Tailnet-Only)]
   │  • Notifikasi email otomatis terkirim ke Admin Mail Hub
   │  • Admin memeriksa Hostname, IP, Role, dan Fingerprint
   │  • Admin klik [Approve] atau [Reject] (bisa [Revoke] kapan saja)
   ▼
[Node Terotorisasi]
   • Menerima token node unik (delivered ONCE, disimpan hash SHA-256 di Hub)
   • Terpasang homelab-sendmail + PAM SSH login notifier (non-blocking)
   • Terisolasi sesuai role & Tailscale ACL (Zero-Trust)
```

---

## Cara Menggunakan (1 Langkah Otomatis)

### A. Untuk Teman / Perangkat Baru yang Ingin Bergabung ke Mesh Admin

Anda membutuhkan **2 hal dari Admin** (dibuat lewat tombol **+ Buat Invite** di Control Center):
1. URL Hub (`https://<TAILNET-HUB>:9443`)
2. **Invite Token sekali pakai** (`INV-...`) yang memiliki batas waktu.

**Ubuntu / Debian / Raspberry Pi:**
```bash
curl -fsSL https://raw.githubusercontent.com/<GITHUB_USER>/homelab-mesh-kit/main/install.sh \
  | sudo bash -s -- --hub https://<TAILNET-HUB>:9443 --invite <INVITE_TOKEN>
```

**Windows PC / Laptop (PowerShell Run as Administrator):**
```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/<GITHUB_USER>/homelab-mesh-kit/main/install.ps1))) `
  -Hub "https://<TAILNET-HUB>:9443" `
  -Invite "<INVITE_TOKEN>"
```

Setelah perintah dijalankan, terminal akan menunggu sampai Admin mengklik **Approve** di Control Center. Begitu disetujui, seluruh konfigurasi langsung selesai otomatis.

---

### B. Untuk Membangun Control Center Mandiri (Self-Hosted)

Prasyarat: Ubuntu/Debian/Raspberry Pi dengan **Docker** (`docker compose`) dan **Tailscale**.

```bash
git clone https://github.com/<GITHUB_USER>/homelab-mesh-kit.git
cd homelab-mesh-kit
sudo ./install.sh --init-hub --domain example.com --email admin@example.com
```

Perintah tunggal di atas otomatis:
- Membuat `.env` lokal dengan *password* dan *session secret* acak yang kuat (`chmod 600`).
- Membuild paket `.deb` (`homelab-mesh-node_1.0.0_all.deb`) dan menyajikannya di `/repo/`.
- Menjalankan **Control Center Dashboard**, **System Mail Hub (Mailpit)**, **Beszel Node Metrics**, dan **Caddy Gateway**.
- Membuka akses **khusus di dalam Tailnet** (`tailscale serve`):
  - `:9443` → Control Center + Webmail `/mail/` *(terkunci login Admin via `forward_auth`)* + `/repo/`
  - `:9444` → Beszel Node Metrics
  - `:2525` → Mesh SMTP Hub *(Tailnet TCP only)*

---

## Struktur Repositori

```text
homelab-mesh-kit/
├── install.sh                       # 1-step installer Linux (mode Join & mode Init-Hub)
├── install.ps1                      # 1-step installer Windows (mode Join)
├── control-center/
│   ├── docker-compose.yml           # Dashboard + Mail Hub + Beszel + Caddy
│   ├── Caddyfile                    # Reverse proxy + forward_auth proteksi /mail
│   ├── .env.example                 # Template konfigurasi (tanpa rahasia)
│   ├── services.example.json        # Contoh daftar service lokal yang dipantau
│   └── dashboard/                   # FastAPI Control Center + Enrollment Authorization Engine
├── node-tools/
│   ├── homelab-sendmail             # CLI mailer stdlib-only ke Mesh Mail Hub
│   ├── homelab-login-notify         # PAM hook non-blocking untuk notifikasi SSH login
│   └── build-deb.sh                 # Builder paket homelab-mesh-node_1.0.0_all.deb
├── docs/
│   └── tailscale-acl-example.json   # Contoh kebijakan Zero-Trust Tailscale ACL untuk node teman
├── ops/
│   └── security-scan.sh             # Pemindai kebocoran IP/domain/secret sebelum git push
├── SECURITY.md                      # Model keamanan & panduan perlindungan
└── LICENSE                          # MIT License
```

---

## Keamanan & Anti-Eksploitasi

Lihat [SECURITY.md](SECURITY.md) untuk rincian penuh. Ringkasnya:
- **Zero-Secret Repo:** Jalankan `./ops/security-scan.sh` sebelum `git push` untuk memastikan tidak ada IP `100.x`, domain asli, atau kunci rahasia yang terbawa.
- **Admin-Only Mail Hub:** Endpoint `/mail/*` dilindungi Caddy `forward_auth` sehingga rekan di Tailnet tidak bisa membaca email admin.
- **Two-Stage Authorization:** Invite token (berlaku terbatas & tersimpan sebagai hash SHA-256) hanya membuka antrean `PENDING`; perangkat tetap tidak mendapat token jaringan sampai Admin menekan **Approve**, dan dapat dicabut kapan saja dengan **Revoke**.
- **Isolasi Node Teman:** Terapkan `docs/tailscale-acl-example.json` di Tailscale Admin Console agar perangkat berlabel `tag:friend` tidak bisa mengakses SSH, database, maupun layanan pribadi Admin.
