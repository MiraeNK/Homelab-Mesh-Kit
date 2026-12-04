# Security Policy & Zero-Trust Threat Model

Dokumen ini menjelaskan bagaimana `homelab-mesh-kit` melindungi server Anda meskipun repositori ini dibagikan secara publik kepada teman atau komunitas.

## 1. Mengapa Orang Asing Tidak Bisa Mengeksploitasi Sistem dari Repo Ini?

1. **Zero Hardcoded Infrastructure:** Tidak ada IP Tailscale (`100.64.0.0/10`), IP LAN, domain asli, nama layanan internal, email asli, maupun *token* di dalam repositori. Semua data lingkungan hanya ada di file `.env` dan `data/control/services.json` lokal di server Anda (keduanya masuk `.gitignore`).
2. **Tailnet-Only Control Plane:** Control Center (`:9443`), Beszel (`:9444`), dan SMTP Hub (`:2525`) hanya diikat ke `127.0.0.1` dan diekspos melalui `tailscale serve` (hanya dapat dijangkau oleh perangkat di dalam Tailnet Anda, **0% terbuka ke internet publik**).
3. **Two-Stage Node Authorization (Invite + Manual Approve):**
   - Invite Token disimpan di SQLite sebagai **hash SHA-256**, punya batas waktu (*TTL*) dan batas jumlah pakai (`max_uses`).
   - Status polling dilindungi header `X-Poll-Secret` acak 256-bit yang hanya diketahui perangkat pengirim.
   - Token node (`NODE-...`) hanya diterbitkan **setelah Admin mengklik Approve** dan langsung dihapus dalam bentuk *cleartext* dari database setelah sekali diambil (*one-time delivery*).
   - Admin dapat mengklik **Revoke** kapan saja untuk membatalkan otorisasi node.
4. **Caddy `forward_auth` pada Webmail (`/mail/*`):** Rekan yang tergabung di Tailnet tetap ditolak saat mencoba mengakses `/mail/` dan diarahkan ke `/login` Admin.
5. **Rate Limiting & Audit Email:** Endpoint `/login` dan `/api/enroll/request` dibatasi jumlah percobaannya per IP, dan setiap percobaan gagal langsung memicu email `[SECURITY ALERT]`.

## 2. Praktik Wajib Sebelum Mengundang Teman

1. **Aktifkan Tailscale ACL (`docs/tailscale-acl-example.json`):** Beri tag `tag:friend` pada perangkat teman agar mereka **hanya** dapat menjangkau port `:9443` (Control Center Enrollment) dan proyek spesifik yang Anda izinkan—**bukan** SSH (`:22`), noVNC (`:8443`), WebDAV, maupun Beszel (`:9444`).
2. **Jangan pernah commit `.env` atau `data/`:** Selalu jalankan `./ops/security-scan.sh` sebelum melakukan `git push`.
3. **Gunakan Invite sekali pakai (`max_uses = 1`, `ttl = 30-60 menit`)** dan kirimkan lewat kanal pribadi (bukan grup publik).
4. **Aktifkan External SMTP Relay** (Resend / Brevo) di `.env` agar setiap `[SECURITY ALERT]` dan `[Approval Required]` langsung masuk ke ponsel Anda.
