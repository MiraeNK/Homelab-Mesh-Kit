#!/usr/bin/env bash
# HomeLAB Mesh Kit — 1-Step Automated Installer (Ubuntu / Debian / Raspberry Pi)
#
# Mode 1 (Join an existing HomeLAB Mesh — requires Admin Invite + Approval in Control Center):
#   curl -fsSL <RAW_REPO_URL>/install.sh | sudo bash -s -- --hub https://<HUB>:9443 --invite <INVITE_TOKEN>
#
# Mode 2 (Initialize your own independent Control Center Hub):
#   sudo ./install.sh --init-hub --domain example.com --email admin@example.com
set -euo pipefail

MODE="join"
HUB_URL=""
INVITE_TOKEN=""
DOMAIN="example.com"
ADMIN_EMAIL="admin@example.com"
WAIT_SECONDS=600

while [[ $# -gt 0 ]]; do
  case "$1" in
    --init-hub) MODE="hub"; shift ;;
    --hub) HUB_URL="${2%/}"; shift 2 ;;
    --invite) INVITE_TOKEN="$2"; shift 2 ;;
    --domain) DOMAIN="$2"; shift 2 ;;
    --email) ADMIN_EMAIL="$2"; shift 2 ;;
    --wait) WAIT_SECONDS="$2"; shift 2 ;;
    -h|--help)
      sed -n '2,9p' "$0"
      exit 0
      ;;
    *) echo "[!] Argumen tidak dikenal: $1"; exit 1 ;;
  esac
done

if [[ $EUID -ne 0 ]]; then
  echo "[!] Jalankan dengan sudo / root."
  exit 1
fi

ensure_deps() {
  for bin in curl python3 openssl; do
    if ! command -v "$bin" >/dev/null 2>&1; then
      apt-get update -qq
      DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl python3 openssl
      break
    fi
  done
}

ensure_tailscale() {
  if ! command -v tailscale >/dev/null 2>&1; then
    echo "[*] Menginstal Tailscale..."
    curl -fsSL https://tailscale.com/install.sh | sh
    systemctl enable --now tailscaled
  fi
  if ! tailscale ip -4 >/dev/null 2>&1; then
    echo "[*] Perangkat belum login Tailscale. Ikuti tautan login di bawah ini:"
    tailscale up --hostname="$(hostname)"
  fi
}

run_init_hub() {
  ensure_deps
  ensure_tailscale
  if ! command -v docker >/dev/null 2>&1; then
    echo "[!] Docker belum terpasang. Instal Docker + docker-compose-plugin terlebih dahulu."
    exit 1
  fi

  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  STACK_DIR="${SCRIPT_DIR}/control-center"
  if [[ ! -f "${STACK_DIR}/docker-compose.yml" ]]; then
    echo "[!] Jalankan --init-hub dari dalam direktori hasil git clone homelab-mesh-kit."
    exit 1
  fi

  TS_IP="$(tailscale ip -4 | head -n1)"
  TS_DNS="$(tailscale status --json | python3 -c 'import sys,json; print(json.load(sys.stdin)["Self"]["DNSName"].rstrip("."))')"
  mkdir -p "${STACK_DIR}/data/mailpit" "${STACK_DIR}/data/beszel" "${STACK_DIR}/data/control" "${STACK_DIR}/repo-public"

  if [[ ! -f "${STACK_DIR}/.env" ]]; then
    ADMIN_PW="$(python3 -c 'import secrets,string; a=string.ascii_letters+string.digits; print("Mesh-"+"".join(secrets.choice(a) for _ in range(14)))')"
    SESSION_SEC="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
    cat >"${STACK_DIR}/.env" <<EOF
TZ=Asia/Jakarta
HOMELAB_DOMAIN=${DOMAIN}
HOMELAB_TAILNET_HOST=${TS_DNS}
HOMELAB_MESH_HUB_IP=${TS_IP}
HOMELAB_ADMIN_EMAIL=${ADMIN_EMAIL}
HOMELAB_ADMIN_PASSWORD=${ADMIN_PW}
HOMELAB_SESSION_SECRET=${SESSION_SEC}
HOMELAB_PUBLIC_REPO_RAW=
HOMELAB_MAIL_FROM=system@${DOMAIN}
HOMELAB_MAIL_TO=${ADMIN_EMAIL}
HOMELAB_SMTP_HOST=127.0.0.1
HOMELAB_SMTP_PORT=2525
MAILPIT_API_URL=http://127.0.0.1:9025/mail/api/v1
MP_SMTP_RELAY_HOST=
MP_SMTP_RELAY_PORT=587
MP_SMTP_RELAY_STARTTLS=true
MP_SMTP_RELAY_AUTH=plain
MP_SMTP_RELAY_USERNAME=
MP_SMTP_RELAY_PASSWORD=
MP_SMTP_RELAY_ALL=false
EOF
    chmod 600 "${STACK_DIR}/.env"
    echo "[+] .env baru dibuat! Password Admin: ${ADMIN_PW}"
  fi

  cp "${SCRIPT_DIR}/install.sh" "${STACK_DIR}/repo-public/"
  cp "${SCRIPT_DIR}/install.ps1" "${STACK_DIR}/repo-public/"
  cp "${SCRIPT_DIR}/node-tools/homelab-sendmail" "${STACK_DIR}/repo-public/"
  cp "${SCRIPT_DIR}/node-tools/homelab-login-notify" "${STACK_DIR}/repo-public/"
  if command -v dpkg-deb >/dev/null 2>&1; then
    bash "${SCRIPT_DIR}/node-tools/build-deb.sh" "${STACK_DIR}/repo-public"
  fi

  (cd "${STACK_DIR}" && docker compose up -d --build)
  tailscale serve --bg --https=9443 http://127.0.0.1:9000
  tailscale serve --bg --https=9444 http://127.0.0.1:9090
  tailscale serve --bg --tcp=2525 tcp://127.0.0.1:2525

  echo ""
  echo "=== HomeLAB Mesh Control Center Siap ==="
  echo "Dashboard : https://${TS_DNS}:9443"
  echo "Webmail   : https://${TS_DNS}:9443/mail/ (Admin Only)"
  echo "Beszel    : https://${TS_DNS}:9444"
  echo "SMTP Mesh : ${TS_IP}:2525 (Tailnet Only)"
}

run_join_node() {
  if [[ -z "$HUB_URL" || -z "$INVITE_TOKEN" ]]; then
    echo "[!] Mode join membutuhkan --hub <URL> dan --invite <TOKEN> dari Admin Control Center."
    echo "    Contoh: sudo bash install.sh --hub https://hub.your-tailnet.ts.net:9443 --invite INV-XXXX"
    exit 1
  fi

  ensure_deps
  ensure_tailscale

  HOSTNAME_SHORT="$(hostname)"
  OS_NAME="$(. /etc/os-release 2>/dev/null && echo "${ID:-linux}-${VERSION_ID:-0}" || uname -s)"
  ARCH="$(dpkg --print-architecture 2>/dev/null || uname -m)"
  TS_IP="$(tailscale ip -4 2>/dev/null | head -n1 || echo 'pending')"

  # Generate unique cryptographic identity for this node
  mkdir -p /etc/homelab-mesh
  chmod 700 /etc/homelab-mesh
  if [[ ! -f /etc/homelab-mesh/node_id.pem ]]; then
    openssl genpkey -algorithm ED25519 -out /etc/homelab-mesh/node_id.pem 2>/dev/null || openssl rand -hex 32 > /etc/homelab-mesh/node_id.pem
    chmod 600 /etc/homelab-mesh/node_id.pem
  fi
  FINGERPRINT="$(sha256sum /etc/homelab-mesh/node_id.pem | awk '{print $1}')"

  echo "=== HomeLAB Mesh Zero-Trust Node Enrollment ==="
  echo "Node        : ${HOSTNAME_SHORT} (${OS_NAME} / ${ARCH})"
  echo "Tailscale IP: ${TS_IP}"
  echo "Fingerprint : ${FINGERPRINT:0:24}..."
  echo "Target Hub  : ${HUB_URL}"

  # Submit enrollment request
  PAYLOAD="$(python3 -c 'import json,sys; print(json.dumps({"invite_token":sys.argv[1],"hostname":sys.argv[2],"os_name":sys.argv[3],"arch":sys.argv[4],"tailscale_ip":sys.argv[5],"fingerprint":sys.argv[6]}))' \
    "$INVITE_TOKEN" "$HOSTNAME_SHORT" "$OS_NAME" "$ARCH" "$TS_IP" "$FINGERPRINT")"

  RESP="$(curl -sS -w "\n%{http_code}" -X POST "${HUB_URL}/api/enroll/request" \
    -H "Content-Type: application/json" -d "$PAYLOAD")"
  HTTP_CODE="$(echo "$RESP" | tail -n1)"
  BODY="$(echo "$RESP" | sed '$d')"

  if [[ "$HTTP_CODE" != "200" ]]; then
    echo "[!] Enrollment ditolak (HTTP ${HTTP_CODE}): ${BODY}"
    exit 1
  fi

  NODE_ID="$(echo "$BODY" | python3 -c 'import sys,json; print(json.load(sys.stdin)["node_id"])')"
  POLL_SECRET="$(echo "$BODY" | python3 -c 'import sys,json; print(json.load(sys.stdin)["poll_secret"])')"

  echo ""
  echo "[*] Permintaan bergabung terkirim (ID: ${NODE_ID})."
  echo "[*] MENUNGGU OTORISASI ADMIN di Control Center (${HUB_URL})..."
  echo "    Minta Admin untuk klik tombol [Approve] pada node '${HOSTNAME_SHORT}'."

  ELAPSED=0
  APPROVED_JSON=""
  while [[ $ELAPSED -lt $WAIT_SECONDS ]]; do
    sleep 3
    ELAPSED=$((ELAPSED + 3))
    ST_RESP="$(curl -sS -H "X-Poll-Secret: ${POLL_SECRET}" "${HUB_URL}/api/enroll/status/${NODE_ID}" || true)"
    STATUS="$(echo "$ST_RESP" | python3 -c 'import sys,json; print(json.load(sys.stdin).get("status",""))' 2>/dev/null || echo "")"
    if [[ "$STATUS" == "APPROVED" ]]; then
      APPROVED_JSON="$ST_RESP"
      echo "[+] OTORISASI DISETUJUI OLEH ADMIN!"
      break
    elif [[ "$STATUS" == "REJECTED" || "$STATUS" == "REVOKED" ]]; then
      echo "[!] Permintaan bergabung DITOLAK oleh Admin (${STATUS})."
      exit 1
    fi
    printf "."
  done
  echo ""

  if [[ -z "$APPROVED_JSON" ]]; then
    echo "[!] Timeout menunggu persetujuan Admin (${WAIT_SECONDS}s)."
    exit 1
  fi

  # Extract issued config & save securely (chmod 600)
  python3 - "$APPROVED_JSON" "$HUB_URL" <<'PYEOF'
import json, sys
d = json.loads(sys.argv[1])
hub = sys.argv[2]
c = d["config"]
conf = f"""HUB_URL={hub}
NODE_ID={d['node_id']}
NODE_ROLE={d['role']}
NODE_TOKEN={d['node_token']}
MAIL_HUB_HOST={c['mail_hub_host']}
MAIL_HUB_PORT={c['mail_hub_port']}
MAIL_FROM={c['mail_from']}
MAIL_TO={c['mail_to']}
"""
with open("/etc/homelab-mesh.conf", "w", encoding="utf-8") as f:
    f.write(conf)
PYEOF
  chmod 600 /etc/homelab-mesh.conf

  # Install mailer & SSH login notifier from Hub /repo/
  curl -fsSL "${HUB_URL}/repo/homelab-sendmail" -o /usr/local/bin/homelab-sendmail
  curl -fsSL "${HUB_URL}/repo/homelab-login-notify" -o /usr/local/bin/homelab-login-notify
  chmod 755 /usr/local/bin/homelab-sendmail /usr/local/bin/homelab-login-notify

  if [[ -f /etc/pam.d/sshd ]] && ! grep -q "homelab-login-notify" /etc/pam.d/sshd; then
    echo "session optional pam_exec.so seteuid /usr/local/bin/homelab-login-notify" >> /etc/pam.d/sshd
  fi

  # Send initial authenticated heartbeat
  NODE_TOKEN="$(grep '^NODE_TOKEN=' /etc/homelab-mesh.conf | cut -d= -f2-)"
  HB_PAYLOAD="$(python3 -c 'import json,sys; print(json.dumps({"node_id":sys.argv[1],"node_token":sys.argv[2],"tailscale_ip":sys.argv[3]}))' "$NODE_ID" "$NODE_TOKEN" "$TS_IP")"
  curl -fsSL -X POST "${HUB_URL}/api/node/heartbeat" -H "Content-Type: application/json" -d "$HB_PAYLOAD" >/dev/null || true

  /usr/local/bin/homelab-sendmail \
    --subject "[Node Active] ${HOSTNAME_SHORT} aktif di HomeLAB Mesh" \
    --body "Node ${HOSTNAME_SHORT} (${TS_IP}) berhasil diotorisasi dan kini aktif di jaringan mesh." >/dev/null 2>&1 || true

  echo "=== Selesai! Node ${HOSTNAME_SHORT} resmi tergabung dan terotorisasi di HomeLAB Mesh ==="
}

if [[ "$MODE" == "hub" ]]; then
  run_init_hub
else
  run_join_node
fi
