#!/usr/bin/env bash
# Pre-push security scanner: memastikan repo bebas dari IP pribadi, domain asli, token, atau secret.
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_DIR"

FAIL=0
check_pattern() {
  local label="$1"
  local regex="$2"
  local hits
  hits="$(grep -rnE --exclude-dir=.git --exclude="security-scan.sh" --exclude=".env.example" --exclude="tailscale-acl-example.json" "$regex" . || true)"
  if [[ -n "$hits" ]]; then
    echo "[FAIL] Ditemukan potensi kebocoran (${label}):"
    echo "$hits"
    FAIL=1
  else
    echo "[OK]   Bersih dari ${label}"
  fi
}

echo "=== HomeLAB Mesh Kit — Pre-Push Security Scan ==="
check_pattern "Tailscale Node IP (100.64-127.x.x non-zero)" '\b100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.[0-9]{1,3}\.[1-9][0-9]{0,2}\b'
check_pattern "Private LAN IP (192.168.x.x)" '\b192\.168\.[0-9]{1,3}\.[0-9]{1,3}\b'
check_pattern "Real Tailnet Domain (*.tail*.ts.net)" '[a-z0-9-]+\.tail[0-9a-f]{4,}\.ts\.net'
check_pattern "Personal .my.id Domain" '[a-z0-9-]+\.my\.id'
check_pattern "Invite / Node Live Tokens" '(INV|NODE)-[A-Za-z0-9_-]{12,}'
check_pattern "Private Keys (PEM)" 'BEGIN (RSA |OPENSSH |EC )?PRIVATE KEY'
check_pattern "Hardcoded Admin Password" 'HOMELAB_ADMIN_PASSWORD=[^C$]'

if [[ -f "control-center/.env" ]]; then
  echo "[WARN] File control-center/.env ada di disk (pastikan ter-ignore oleh git!)."
fi

if [[ "$FAIL" -ne 0 ]]; then
  echo ""
  echo "[!] SCAN GAGAL: Bersihkan temuan di atas sebelum melakukan git push!"
  exit 1
fi

echo ""
echo "[+] SEMUA PEMERIKSAAN LULUS — Repo aman untuk dibagikan/di-push ke publik."
