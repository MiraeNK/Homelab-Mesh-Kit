from __future__ import annotations

import collections
import datetime
import email.message
import email.utils
import hashlib
import hmac
import http.client
import json
import os
import re
import secrets
import smtplib
import socket
import sqlite3
import time
from pathlib import Path
from typing import Any

import httpx
import psutil
from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from pydantic import BaseModel, Field

app = FastAPI(title="HomeLAB Mesh Control Center", docs_url=None, redoc_url=None)

# --- Configuration (100% driven by environment variables — ZERO hardcoded personal data) ---
ADMIN_EMAIL = os.getenv("HOMELAB_ADMIN_EMAIL", "admin@example.com").strip().lower()
ADMIN_PASSWORD = os.getenv("HOMELAB_ADMIN_PASSWORD", "")
SESSION_SECRET = os.getenv("HOMELAB_SESSION_SECRET", secrets.token_hex(32))
MAIL_FROM = os.getenv("HOMELAB_MAIL_FROM", "system@example.com")
MAIL_TO = os.getenv("HOMELAB_MAIL_TO", ADMIN_EMAIL)
SMTP_HOST = os.getenv("HOMELAB_SMTP_HOST", "127.0.0.1")
SMTP_PORT = int(os.getenv("HOMELAB_SMTP_PORT", "2525"))
MAILPIT_API = os.getenv("MAILPIT_API_URL", "http://127.0.0.1:9025/mail/api/v1")
TAILSCALE_SOCK = os.getenv("TAILSCALE_SOCK", "/var/run/tailscale/tailscaled.sock")
DOCKER_SOCK = os.getenv("DOCKER_SOCK", "/var/run/docker.sock")
TAILNET_HOST = os.getenv("HOMELAB_TAILNET_HOST", "localhost")
MESH_HUB_IP = os.getenv("HOMELAB_MESH_HUB_IP", "127.0.0.1")
DOMAIN = os.getenv("HOMELAB_DOMAIN", "example.com")
REPO_URL = os.getenv("HOMELAB_PUBLIC_REPO_RAW", "")
SERVICES_FILE = os.getenv("HOMELAB_SERVICES_FILE", "/app/data/services.json")
DB_PATH = os.getenv("HOMELAB_DB_PATH", "/app/data/control.db")
RELAY_ENABLED = bool(os.getenv("MP_SMTP_RELAY_HOST", "").strip())

COOKIE_NAME = "homelab_session"
SESSION_TTL = 86400 * 7
SAFE_STR = re.compile(r"^[a-zA-Z0-9._:@/-]{1,80}$")

# Simple in-memory rate limiter: {bucket_key: deque[timestamps]}
_RATE_BUCKETS: dict[str, collections.deque[float]] = collections.defaultdict(collections.deque)


def _check_rate_limit(key: str, max_hits: int = 10, window_sec: int = 60) -> None:
    now = time.time()
    q = _RATE_BUCKETS[key]
    while q and now - q[0] > window_sec:
        q.popleft()
    if len(q) >= max_hits:
        raise HTTPException(status_code=429, detail="Terlalu banyak percobaan. Coba lagi nanti.")
    q.append(now)


def _sha256(val: str) -> str:
    return hashlib.sha256(val.encode("utf-8")).hexdigest()


def _db() -> sqlite3.Connection:
    Path(DB_PATH).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=5)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with _db() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS invites (
                id TEXT PRIMARY KEY,
                token_hash TEXT UNIQUE NOT NULL,
                role TEXT NOT NULL,
                note TEXT DEFAULT '',
                max_uses INTEGER NOT NULL DEFAULT 1,
                used_count INTEGER NOT NULL DEFAULT 0,
                expires_at INTEGER NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS nodes (
                id TEXT PRIMARY KEY,
                hostname TEXT NOT NULL,
                os_name TEXT NOT NULL,
                arch TEXT NOT NULL,
                tailscale_ip TEXT NOT NULL,
                fingerprint TEXT NOT NULL,
                role TEXT NOT NULL,
                status TEXT NOT NULL,
                invite_id TEXT,
                poll_secret_hash TEXT NOT NULL,
                node_token_hash TEXT,
                issued_token_once TEXT,
                requested_at TEXT NOT NULL,
                decided_at TEXT,
                last_heartbeat TEXT
            );
            """
        )


init_db()


def load_services_config() -> list[dict[str, Any]]:
    p = Path(SERVICES_FILE)
    if p.exists():
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(data, list):
                return data
        except Exception:
            pass
    return [
        {"name": "System Mail Hub", "url": "http://127.0.0.1:9025/mail/", "public": f"https://{TAILNET_HOST}:9443/mail/", "scope": "Admin Only"},
        {"name": "Beszel Node Metrics", "url": "http://127.0.0.1:9090", "public": f"https://{TAILNET_HOST}:9444", "scope": "Tailnet Only"},
    ]


def _sign_session(email_addr: str, exp: int) -> str:
    payload = f"{email_addr}|{exp}"
    sig = hmac.new(SESSION_SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()
    return f"{payload}|{sig}"


def _verify_session(token: str | None) -> str | None:
    if not token:
        return None
    parts = token.split("|")
    if len(parts) != 3:
        return None
    email_addr, exp_s, sig = parts
    try:
        exp = int(exp_s)
    except ValueError:
        return None
    if time.time() > exp:
        return None
    expected = hmac.new(SESSION_SECRET.encode(), f"{email_addr}|{exp}".encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return None
    return email_addr


def _require_auth(request: Request) -> str | None:
    return _verify_session(request.cookies.get(COOKIE_NAME))


def send_system_email(subject: str, body_text: str, to_addr: str | None = None) -> tuple[bool, str]:
    msg = email.message.EmailMessage()
    msg["From"] = f"HomeLAB Mesh System <{MAIL_FROM}>"
    msg["To"] = to_addr or MAIL_TO
    msg["Subject"] = subject
    msg["Date"] = email.utils.formatdate(localtime=True)
    msg.set_content(body_text)
    try:
        with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=5) as server:
            server.send_message(msg)
        return True, "sent"
    except Exception as exc:
        return False, str(exc)


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, socket_path: str, timeout: float = 3.0):
        super().__init__("localhost", timeout=timeout)
        self._socket_path = socket_path

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self._socket_path)


def _unix_json_get(socket_path: str, path: str, host_header: str = "local-tailscaled.sock") -> Any:
    if not os.path.exists(socket_path):
        return None
    conn = _UnixHTTPConnection(socket_path, timeout=3.0)
    try:
        conn.request("GET", path, headers={"Host": host_header})
        resp = conn.getresponse()
        raw = resp.read()
        if resp.status >= 400:
            return None
        return json.loads(raw.decode("utf-8", errors="replace"))
    except Exception:
        return None
    finally:
        conn.close()


def get_tailscale_nodes() -> list[dict[str, Any]]:
    data = _unix_json_get(TAILSCALE_SOCK, "/localapi/v0/status", host_header="local-tailscaled.sock")
    if not data:
        return []
    nodes: list[dict[str, Any]] = []
    self_node = data.get("Self")
    if self_node:
        nodes.append({
            "name": (self_node.get("HostName") or "self").strip(),
            "ip": (self_node.get("TailscaleIPs") or ["-"])[0],
            "os": self_node.get("OS") or "-",
            "online": True,
            "is_self": True,
        })
    for peer in (data.get("Peer") or {}).values():
        nodes.append({
            "name": (peer.get("HostName") or "peer").strip(),
            "ip": (peer.get("TailscaleIPs") or ["-"])[0],
            "os": peer.get("OS") or "-",
            "online": bool(peer.get("Online", False)),
            "is_self": False,
        })
    nodes.sort(key=lambda n: (not n["is_self"], not n["online"], n["name"].lower()))
    return nodes


def get_docker_containers() -> list[dict[str, Any]]:
    data = _unix_json_get(DOCKER_SOCK, "/containers/json?all=1", host_header="localhost")
    if not isinstance(data, list):
        return []
    out = []
    for c in data:
        names = c.get("Names") or ["/unknown"]
        out.append({
            "name": names[0].lstrip("/"),
            "image": c.get("Image", "-"),
            "state": c.get("State", "-"),
            "status": c.get("Status", "-"),
        })
    out.sort(key=lambda x: (x["state"] != "running", x["name"].lower()))
    return out


def get_host_metrics() -> dict[str, Any]:
    mem = psutil.virtual_memory()
    swap = psutil.swap_memory()
    disk = psutil.disk_usage("/")
    temp_c = None
    temp_path = Path("/sys/class/thermal/thermal_zone0/temp")
    if temp_path.exists():
        try:
            temp_c = round(int(temp_path.read_text().strip()) / 1000.0, 1)
        except Exception:
            temp_c = None
    uptime_s = int(time.time() - psutil.boot_time())
    days, rem = divmod(uptime_s, 86400)
    hours, rem = divmod(rem, 3600)
    mins, _ = divmod(rem, 60)
    return {
        "hostname": socket.gethostname(),
        "cpu_percent": psutil.cpu_percent(interval=0.1),
        "cpu_cores": psutil.cpu_count(logical=True),
        "mem_used_gb": round((mem.total - mem.available) / (1024**3), 2),
        "mem_total_gb": round(mem.total / (1024**3), 2),
        "mem_percent": mem.percent,
        "swap_total_mb": round(swap.total / (1024**2), 0),
        "disk_used_gb": round(disk.used / (1024**3), 1),
        "disk_total_gb": round(disk.total / (1024**3), 1),
        "disk_percent": disk.percent,
        "temp_c": temp_c,
        "uptime": f"{days}d {hours}h {mins}m",
        "relay_enabled": RELAY_ENABLED,
        "domain": DOMAIN,
        "tailnet_host": TAILNET_HOST,
        "mesh_hub_ip": MESH_HUB_IP,
        "public_repo_raw": REPO_URL,
    }


async def probe_services() -> list[dict[str, Any]]:
    results = []
    svcs = load_services_config()
    async with httpx.AsyncClient(timeout=2.0, follow_redirects=True) as client:
        for svc in svcs:
            ok = False
            detail = "down"
            if svc.get("tcp_only"):
                try:
                    host, port_s = svc["url"].replace("http://", "").split(":")
                    with socket.create_connection((host, int(port_s)), timeout=1.5):
                        ok = True
                        detail = "TCP OK"
                except Exception:
                    detail = "unreachable"
            else:
                try:
                    r = await client.get(svc["url"])
                    ok = r.status_code < 500
                    detail = f"HTTP {r.status_code}"
                except Exception:
                    detail = "unreachable"
            results.append({
                "name": svc["name"],
                "public": svc.get("public", "#"),
                "scope": svc.get("scope", "-"),
                "ok": ok,
                "detail": detail,
            })
    return results


async def get_recent_emails(limit: int = 8) -> dict[str, Any]:
    try:
        async with httpx.AsyncClient(timeout=2.5) as client:
            r = await client.get(f"{MAILPIT_API}/messages?limit={limit}")
            if r.status_code == 200:
                payload = r.json()
                msgs = []
                for m in payload.get("messages", []):
                    frm = m.get("From") or {}
                    msgs.append({
                        "id": m.get("ID"),
                        "subject": m.get("Subject") or "(no subject)",
                        "from": frm.get("Address") or "-",
                        "created": (m.get("Created") or "")[:19].replace("T", " "),
                        "read": bool(m.get("Read", False)),
                    })
                return {"total": payload.get("total", len(msgs)), "unread": payload.get("unread", 0), "messages": msgs}
    except Exception:
        pass
    return {"total": 0, "unread": 0, "messages": []}


# --- Pydantic Models for Enrollment & Authorization ---
class InviteCreate(BaseModel):
    role: str = Field(default="worker", max_length=32)
    note: str = Field(default="", max_length=80)
    ttl_minutes: int = Field(default=60, ge=5, le=1440)
    max_uses: int = Field(default=1, ge=1, le=20)


class EnrollRequest(BaseModel):
    invite_token: str = Field(..., min_length=8, max_length=128)
    hostname: str = Field(..., min_length=1, max_length=64)
    os_name: str = Field(..., min_length=1, max_length=40)
    arch: str = Field(..., min_length=1, max_length=32)
    tailscale_ip: str = Field(default="pending", max_length=64)
    fingerprint: str = Field(..., min_length=8, max_length=128)


class HeartbeatRequest(BaseModel):
    node_id: str = Field(..., min_length=4, max_length=64)
    node_token: str = Field(..., min_length=16, max_length=128)
    tailscale_ip: str = Field(default="", max_length=64)


def _validate_safe(val: str, field_name: str) -> str:
    val = val.strip()
    if not SAFE_STR.match(val):
        raise HTTPException(status_code=400, detail=f"Format tidak valid untuk {field_name}")
    return val


# --- Caddy Forward-Auth Endpoint (protects /mail/* so ONLY logged-in Admin can access) ---
@app.get("/api/auth-check")
async def auth_check(request: Request):
    if _require_auth(request):
        return JSONResponse({"authenticated": True}, status_code=200)
    return RedirectResponse("/login", status_code=302)


@app.get("/healthz")
async def healthz():
    return {"status": "ok"}


# --- Auth Routes ---
LOGIN_HTML = """<!doctype html>
<html lang="id">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>HomeLAB Control Center — Login</title>
<style>
  :root{--bg:#0b1020;--card:#121a2e;--border:#24304d;--text:#e6edf7;--muted:#90a0bd;--accent:#38bdf8;--err:#f87171}
  *{box-sizing:border-box} body{margin:0;min-height:100vh;display:grid;place-items:center;background:radial-gradient(circle at top,#162447,#0b1020 65%);color:var(--text);font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
  .card{width:min(410px,92vw);background:var(--card);border:1px solid var(--border);border-radius:16px;padding:30px;box-shadow:0 20px 50px rgba(0,0,0,.45)}
  h1{margin:0 0 6px;font-size:1.35rem} .sub{color:var(--muted);font-size:.88rem;margin:0 0 22px}
  label{display:block;font-size:.82rem;color:var(--muted);margin:14px 0 6px}
  input{width:100%;padding:11px 12px;border-radius:10px;border:1px solid var(--border);background:#0c1324;color:var(--text);font-size:.95rem}
  input:focus{outline:none;border-color:var(--accent)}
  button{margin-top:20px;width:100%;padding:12px;border:0;border-radius:10px;background:linear-gradient(135deg,#0284c7,#38bdf8);color:#061221;font-weight:700;font-size:.95rem;cursor:pointer}
  .err{background:rgba(248,113,113,.12);border:1px solid rgba(248,113,113,.35);color:var(--err);padding:10px 12px;border-radius:10px;font-size:.85rem;margin-bottom:14px}
  .badge{display:inline-block;font-size:.72rem;padding:3px 9px;border-radius:999px;background:rgba(56,189,248,.14);color:var(--accent);margin-bottom:10px}
</style>
</head>
<body>
  <form class="card" method="post" action="/login">
    <span class="badge">Zero-Trust Admin Gate</span>
    <h1>HomeLAB Mesh Control</h1>
    <p class="sub">Semua aktivitas login dan permintaan otorisasi node tercatat di System Mail Hub.</p>
    __ERR__
    <label>Admin Email</label>
    <input type="email" name="email" placeholder="admin@domain" required autocomplete="username">
    <label>Password</label>
    <input type="password" name="password" required autocomplete="current-password" autofocus>
    <button type="submit">Masuk ke Control Center</button>
  </form>
</body>
</html>"""


DASHBOARD_HTML = """<!doctype html>
<html lang="id">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>HomeLAB Mesh Control Center</title>
<style>
  :root{--bg:#090e1a;--card:#11192b;--card2:#0d1424;--border:#202d47;--text:#e8eef8;--muted:#8fa1bf;--accent:#38bdf8;--ok:#34d399;--warn:#fbbf24;--bad:#f87171}
  *{box-sizing:border-box}
  body{margin:0;background:var(--bg);color:var(--text);font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;line-height:1.45}
  header{position:sticky;top:0;z-index:10;background:rgba(9,14,26,.92);backdrop-filter:blur(10px);border-bottom:1px solid var(--border);padding:14px 24px;display:flex;flex-wrap:wrap;gap:12px;align-items:center;justify-content:space-between}
  .brand{display:flex;align-items:center;gap:10px;font-weight:700;font-size:1.05rem}
  .dot{width:10px;height:10px;border-radius:50%;background:var(--ok);box-shadow:0 0 10px var(--ok)}
  nav{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
  .btn{display:inline-flex;align-items:center;gap:6px;padding:7px 13px;border-radius:9px;border:1px solid var(--border);background:var(--card);color:var(--text);text-decoration:none;font-size:.84rem;cursor:pointer}
  .btn:hover{border-color:var(--accent);color:var(--accent)}
  .btn-primary{background:rgba(56,189,248,.16);border-color:rgba(56,189,248,.45);color:var(--accent)}
  .btn-ok{background:rgba(52,211,153,.15);border-color:rgba(52,211,153,.45);color:var(--ok)}
  .btn-bad{background:rgba(248,113,113,.14);border-color:rgba(248,113,113,.45);color:var(--bad)}
  .btn-sm{padding:4px 9px;font-size:.77rem;border-radius:7px}
  main{max-width:1360px;margin:0 auto;padding:22px}
  .kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:14px;margin-bottom:20px}
  .kpi{background:var(--card);border:1px solid var(--border);border-radius:14px;padding:16px}
  .kpi .lbl{font-size:.78rem;color:var(--muted)} .kpi .val{font-size:1.45rem;font-weight:700;margin-top:4px} .kpi .sub{font-size:.76rem;color:var(--muted);margin-top:4px}
  .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(430px,1fr));gap:18px;margin-bottom:18px}
  .panel{background:var(--card);border:1px solid var(--border);border-radius:14px;padding:18px;margin-bottom:18px}
  .grid .panel{margin-bottom:0}
  .panel-head{display:flex;align-items:center;justify-content:space-between;margin-bottom:14px;gap:10px;flex-wrap:wrap}
  .panel h2{margin:0;font-size:1rem}
  table{width:100%;border-collapse:collapse;font-size:.84rem}
  th,td{text-align:left;padding:9px 8px;border-bottom:1px solid rgba(32,45,71,.7);vertical-align:middle}
  th{color:var(--muted);font-weight:600;font-size:.75rem;text-transform:uppercase;letter-spacing:.04em}
  .pill{display:inline-block;padding:2px 8px;border-radius:999px;font-size:.73rem;font-weight:600}
  .ok{background:rgba(52,211,153,.14);color:var(--ok)}
  .bad{background:rgba(248,113,113,.15);color:var(--bad)}
  .warn{background:rgba(251,191,36,.15);color:var(--warn)}
  .info{background:rgba(56,189,248,.14);color:var(--accent)}
  pre{margin:8px 0 12px;padding:12px;border-radius:10px;background:var(--card2);border:1px solid var(--border);overflow-x:auto;font-size:.79rem;color:#c7e5ff;white-space:pre-wrap;word-break:break-all}
  .form-row{display:flex;flex-wrap:wrap;gap:10px;align-items:end;margin-bottom:14px}
  .field{display:flex;flex-direction:column;gap:4px}
  .field label{font-size:.75rem;color:var(--muted)}
  input,select{padding:8px 10px;border-radius:8px;border:1px solid var(--border);background:var(--card2);color:var(--text);font-size:.84rem}
  .invite-box{display:none;background:rgba(56,189,248,.07);border:1px solid rgba(56,189,248,.35);border-radius:12px;padding:14px;margin-bottom:16px}
  a.link{color:var(--accent);text-decoration:none} a.link:hover{text-decoration:underline}
  .muted{color:var(--muted);font-size:.82rem}
  .toast{position:fixed;bottom:18px;right:18px;background:#162447;border:1px solid var(--accent);padding:10px 14px;border-radius:10px;font-size:.85rem;display:none;z-index:100}
  @media(max-width:520px){.grid{grid-template-columns:1fr}}
</style>
</head>
<body>
<header>
  <div class="brand"><span class="dot"></span>HomeLAB Mesh Control Center <span class="pill info" id="hostBadge">seed</span></div>
  <nav>
    <a class="btn btn-primary" href="/mail/" target="_blank">Webmail (Admin Only)</a>
    <a class="btn" id="beszelLink" href="#" target="_blank">Beszel Metrics</a>
    <a class="btn" href="/repo/" target="_blank">Package Repo</a>
    <button class="btn" onclick="sendTestMail()">Test Email</button>
    <button class="btn" onclick="loadAll()">Refresh</button>
    <form method="post" action="/logout" style="margin:0"><button class="btn" type="submit">Logout</button></form>
  </nav>
</header>
<main>
  <div class="kpis" id="kpis"></div>

  <!-- NODE AUTHORIZATION & ENROLLMENT PANEL -->
  <section class="panel">
    <div class="panel-head">
      <h2>Node Authorization &amp; Zero-Trust Enrollment (Otorisasi Bergabung ke Mesh)</h2>
      <span class="pill warn" id="pendingBadge">0 menunggu otorisasi</span>
    </div>
    <p class="muted" style="margin-top:0">
      Setiap perangkat baru (PC Windows, Laptop, atau perangkat teman Anda) <strong>wajib memakai Invite Token sekali pakai</strong> dan <strong>menunggu persetujuan (Approve)</strong> Anda di sini sebelum menerima konfigurasi dan token jaringan.
    </p>
    <div class="form-row">
      <div class="field">
        <label>Role Node</label>
        <select id="invRole">
          <option value="worker">worker (Device Pribadi)</option>
          <option value="friend">friend (Node Teman - Terbatas)</option>
          <option value="gateway">gateway (Ingress/Tunnel)</option>
        </select>
      </div>
      <div class="field">
        <label>Catatan (Mis. Laptop Budi)</label>
        <input id="invNote" type="text" placeholder="pc-windows / teman-a" maxlength="60">
      </div>
      <div class="field">
        <label>Masa Berlaku</label>
        <select id="invTtl">
          <option value="30">30 Menit</option>
          <option value="60" selected>1 Jam</option>
          <option value="360">6 Jam</option>
          <option value="1440">24 Jam</option>
        </select>
      </div>
      <div class="field">
        <label>Maks. Pakai</label>
        <input id="invMax" type="number" value="1" min="1" max="10" style="width:76px">
      </div>
      <button class="btn btn-primary" onclick="createInvite()">+ Buat Invite &amp; Perintah 1-Langkah</button>
    </div>

    <div class="invite-box" id="inviteResult">
      <div style="display:flex;justify-content:space-between;align-items:center;gap:8px">
        <strong>Invite Token Aktif (Simpan — hanya tampil 1 kali): <code id="invTokenText"></code></strong>
        <button class="btn btn-sm" onclick="document.getElementById('inviteResult').style.display='none'">Tutup</button>
      </div>
      <div class="muted" style="margin-top:8px">1-Langkah Otomatis untuk <strong>Ubuntu / Debian / Raspberry Pi</strong>:</div>
      <pre id="invCmdLinux"></pre>
      <div class="muted">1-Langkah Otomatis untuk <strong>Windows PC / Laptop (PowerShell Admin)</strong>:</div>
      <pre id="invCmdWin"></pre>
    </div>

    <table>
      <thead>
        <tr><th>Hostname</th><th>Role</th><th>OS / Arch</th><th>Tailscale IP</th><th>Fingerprint</th><th>Status</th><th>Aksi Otorisasi</th></tr>
      </thead>
      <tbody id="enrollBody"></tbody>
    </table>
  </section>

  <div class="grid">
    <section class="panel">
      <div class="panel-head"><h2>Mesh Network Peers (Tailscale)</h2><span class="muted" id="meshSummary"></span></div>
      <table><thead><tr><th>Node</th><th>Tailscale IP</th><th>OS</th><th>Status</th></tr></thead><tbody id="meshBody"></tbody></table>
    </section>

    <section class="panel">
      <div class="panel-head"><h2>Active Services &amp; Endpoints</h2><span class="muted" id="svcSummary"></span></div>
      <table><thead><tr><th>Service</th><th>Scope</th><th>Status</th><th>Link</th></tr></thead><tbody id="svcBody"></tbody></table>
    </section>
  </div>

  <div class="grid">
    <section class="panel">
      <div class="panel-head"><h2>System Mail &amp; Login Audit</h2><a class="link" href="/mail/" target="_blank">Buka Inbox Lengkap →</a></div>
      <div class="muted" id="mailRelayInfo" style="margin-bottom:10px"></div>
      <table><thead><tr><th>Subject</th><th>From</th><th>Time</th></tr></thead><tbody id="mailBody"></tbody></table>
    </section>

    <section class="panel">
      <div class="panel-head"><h2>Docker Workloads</h2><span class="muted" id="dockerSummary"></span></div>
      <table><thead><tr><th>Container</th><th>Image</th><th>Status</th></tr></thead><tbody id="dockerBody"></tbody></table>
    </section>
  </div>
</main>
<div class="toast" id="toast"></div>
<script>
let CURRENT_HOST = null;
function showToast(msg){const t=document.getElementById('toast');t.textContent=msg;t.style.display='block';setTimeout(()=>t.style.display='none',3800);}
function esc(s){return String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}

async function loadAll(){
  const res = await fetch('/api/overview');
  if(res.status===401){location.href='/login';return;}
  const d = await res.json();
  const h = d.host;
  CURRENT_HOST = h;
  document.getElementById('hostBadge').textContent = h.hostname;
  document.getElementById('beszelLink').href = `https://${h.tailnet_host}:9444`;

  const onlineNodes = d.mesh.filter(n=>n.online).length;
  const okSvcs = d.services.filter(s=>s.ok).length;
  const pendingCount = d.enrollments.filter(e=>e.status==='PENDING').length;
  document.getElementById('pendingBadge').textContent = `${pendingCount} menunggu otorisasi`;
  document.getElementById('pendingBadge').className = `pill ${pendingCount>0?'warn':'ok'}`;

  document.getElementById('kpis').innerHTML = `
    <div class="kpi"><div class="lbl">CPU &amp; Thermal</div><div class="val">${h.cpu_percent}%</div><div class="sub">${h.cpu_cores} cores • ${h.temp_c ?? '-'}°C</div></div>
    <div class="kpi"><div class="lbl">Memory &amp; Swap</div><div class="val">${h.mem_used_gb} / ${h.mem_total_gb} GB</div><div class="sub">${h.mem_percent}% RAM • Swap ${h.swap_total_mb} MB</div></div>
    <div class="kpi"><div class="lbl">SSD Storage (/)</div><div class="val">${h.disk_percent}%</div><div class="sub">${h.disk_used_gb} / ${h.disk_total_gb} GB</div></div>
    <div class="kpi"><div class="lbl">Mesh Peers</div><div class="val">${onlineNodes} / ${d.mesh.length}</div><div class="sub">Uptime ${h.uptime}</div></div>
    <div class="kpi"><div class="lbl">Authorized Nodes</div><div class="val">${d.enrollments.filter(e=>e.status==='APPROVED').length}</div><div class="sub">${pendingCount} pending approval</div></div>
    <div class="kpi"><div class="lbl">System Emails</div><div class="val">${d.mail.total}</div><div class="sub">${d.mail.unread} unread in Mail Hub</div></div>
  `;

  document.getElementById('enrollBody').innerHTML = d.enrollments.length
    ? d.enrollments.map(e=>{
        const stClass = e.status==='APPROVED'?'ok':(e.status==='PENDING'?'warn':'bad');
        let actions = '';
        if(e.status==='PENDING'){
          actions = `<button class="btn btn-sm btn-ok" onclick="decideNode('${esc(e.id)}','approve')">Approve</button> <button class="btn btn-sm btn-bad" onclick="decideNode('${esc(e.id)}','reject')">Reject</button>`;
        } else if(e.status==='APPROVED'){
          actions = `<button class="btn btn-sm btn-bad" onclick="decideNode('${esc(e.id)}','revoke')">Revoke</button>`;
        } else {
          actions = `<span class="muted">-</span>`;
        }
        return `<tr>
          <td><strong>${esc(e.hostname)}</strong><div class="muted">${esc(e.requested_at)}</div></td>
          <td><span class="pill info">${esc(e.role)}</span></td>
          <td class="muted">${esc(e.os_name)} / ${esc(e.arch)}</td>
          <td><code>${esc(e.tailscale_ip)}</code></td>
          <td><code>${esc(e.fingerprint.slice(0,16))}…</code></td>
          <td><span class="pill ${stClass}">${esc(e.status)}</span></td>
          <td>${actions}</td>
        </tr>`;
      }).join('')
    : `<tr><td colspan="7" class="muted">Belum ada permintaan otorisasi node. Klik "+ Buat Invite" untuk mengundang perangkat baru.</td></tr>`;

  document.getElementById('meshSummary').textContent = `${onlineNodes} online`;
  document.getElementById('meshBody').innerHTML = d.mesh.map(n=>`
    <tr>
      <td><strong>${esc(n.name)}</strong>${n.is_self?' <span class="pill info">seed</span>':''}</td>
      <td><code>${esc(n.ip)}</code></td>
      <td>${esc(n.os)}</td>
      <td><span class="pill ${n.online?'ok':'bad'}">${n.online?'online':'offline'}</span></td>
    </tr>`).join('');

  document.getElementById('svcSummary').textContent = `${okSvcs}/${d.services.length} healthy`;
  document.getElementById('svcBody').innerHTML = d.services.map(s=>`
    <tr>
      <td><strong>${esc(s.name)}</strong></td>
      <td class="muted">${esc(s.scope)}</td>
      <td><span class="pill ${s.ok?'ok':'bad'}">${esc(s.detail)}</span></td>
      <td><a class="link" href="${esc(s.public)}" target="_blank">Open ↗</a></td>
    </tr>`).join('');

  document.getElementById('mailRelayInfo').innerHTML = h.relay_enabled
    ? `<span class="pill ok">External SMTP Relay Aktif</span> Email disimpan lokal &amp; diteruskan ke inbox publik.`
    : `<span class="pill warn">Local Mesh Mail Mode</span> Isi <code>MP_SMTP_RELAY_HOST</code> di <code>.env</code> untuk relay ke Cloudflare/Resend/Brevo.`;

  document.getElementById('mailBody').innerHTML = d.mail.messages.length
    ? d.mail.messages.map(m=>`<tr><td>${esc(m.subject)}</td><td class="muted">${esc(m.from)}</td><td class="muted">${esc(m.created)}</td></tr>`).join('')
    : `<tr><td colspan="3" class="muted">Belum ada email.</td></tr>`;

  document.getElementById('dockerSummary').textContent = `${d.containers.filter(c=>c.state==='running').length} running`;
  document.getElementById('dockerBody').innerHTML = d.containers.map(c=>`
    <tr>
      <td><code>${esc(c.name)}</code></td>
      <td class="muted">${esc(c.image)}</td>
      <td><span class="pill ${c.state==='running'?'ok':'bad'}">${esc(c.status)}</span></td>
    </tr>`).join('');
}

async function createInvite(){
  const body = {
    role: document.getElementById('invRole').value,
    note: document.getElementById('invNote').value,
    ttl_minutes: Number(document.getElementById('invTtl').value),
    max_uses: Number(document.getElementById('invMax').value)
  };
  const r = await fetch('/api/admin/invites', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(body)});
  const j = await r.json();
  if(!r.ok){ showToast('Gagal membuat invite: ' + (j.detail||r.status)); return; }
  const hubUrl = `https://${CURRENT_HOST.tailnet_host}:9443`;
  const scriptBase = CURRENT_HOST.public_repo_raw || `${hubUrl}/repo`;
  document.getElementById('invTokenText').textContent = j.invite_token;
  document.getElementById('invCmdLinux').textContent = `curl -fsSL ${scriptBase}/install.sh | sudo bash -s -- --hub ${hubUrl} --invite ${j.invite_token}`;
  document.getElementById('invCmdWin').textContent = `& ([scriptblock]::Create((irm ${scriptBase}/install.ps1))) -Hub "${hubUrl}" -Invite "${j.invite_token}"`;
  document.getElementById('inviteResult').style.display = 'block';
  showToast('Invite Token sekali pakai dibuat! Kirim perintah ke device target.');
}

async function decideNode(nodeId, action){
  const r = await fetch(`/api/admin/nodes/${encodeURIComponent(nodeId)}/${action}`, {method:'POST'});
  const j = await r.json();
  showToast(r.ok ? `Node ${j.hostname} -> ${j.status}` : 'Gagal: ' + (j.detail||r.status));
  loadAll();
}

async function sendTestMail(){
  const r = await fetch('/api/test-email', {method:'POST'});
  const j = await r.json();
  showToast(j.ok ? 'Test email berhasil dikirim!' : 'Gagal: ' + j.detail);
  setTimeout(loadAll, 500);
}
loadAll();
setInterval(loadAll, 10000);
</script>
</body>
</html>"""


@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request):
    if _require_auth(request):
        return RedirectResponse("/", status_code=302)
    return HTMLResponse(LOGIN_HTML.replace("__ERR__", ""))


@app.post("/login")
async def do_login(request: Request, email: str = Form(...), password: str = Form(...)):
    client_ip = request.headers.get("x-forwarded-for") or (request.client.host if request.client else "unknown")
    _check_rate_limit(f"login:{client_ip}", max_hits=6, window_sec=60)
    ua = request.headers.get("user-agent", "unknown")
    now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S %Z")
    ok_email = hmac.compare_digest(email.strip().lower(), ADMIN_EMAIL)
    ok_pw = bool(ADMIN_PASSWORD) and hmac.compare_digest(password, ADMIN_PASSWORD)
    if ok_email and ok_pw:
        send_system_email(
            subject=f"[HomeLAB Login] Admin login sukses ({email.strip().lower()})",
            body_text=f"Login berhasil ke HomeLAB Control Center.\n\nUser: {email.strip().lower()}\nSource IP: {client_ip}\nWaktu: {now_str}\nUser-Agent: {ua}\n",
        )
        token = _sign_session(ADMIN_EMAIL, int(time.time()) + SESSION_TTL)
        resp = RedirectResponse("/", status_code=302)
        resp.set_cookie(COOKIE_NAME, token, max_age=SESSION_TTL, httponly=True, samesite="lax", secure=True)
        return resp

    send_system_email(
        subject="[SECURITY ALERT] Percobaan login gagal di HomeLAB Control Center",
        body_text=f"Percobaan login GAGAL.\n\nEmail dicoba: {email}\nSource IP: {client_ip}\nWaktu: {now_str}\nUser-Agent: {ua}\n",
    )
    return HTMLResponse(LOGIN_HTML.replace("__ERR__", '<div class="err">Email atau password salah. Insiden tercatat ke Mail Hub.</div>'), status_code=401)


@app.post("/logout")
async def logout():
    resp = RedirectResponse("/login", status_code=302)
    resp.delete_cookie(COOKIE_NAME)
    return resp


@app.get("/", response_class=HTMLResponse)
async def dashboard(request: Request):
    if not _require_auth(request):
        return RedirectResponse("/login", status_code=302)
    return HTMLResponse(DASHBOARD_HTML)


@app.get("/api/overview")
async def api_overview(request: Request):
    if not _require_auth(request):
        raise HTTPException(status_code=401, detail="unauthorized")
    services = await probe_services()
    mail = await get_recent_emails(limit=8)
    with _db() as conn:
        rows = conn.execute(
            "SELECT id, hostname, os_name, arch, tailscale_ip, fingerprint, role, status, requested_at, decided_at, last_heartbeat "
            "FROM nodes ORDER BY CASE status WHEN 'PENDING' THEN 0 WHEN 'APPROVED' THEN 1 ELSE 2 END, requested_at DESC LIMIT 50"
        ).fetchall()
    return JSONResponse({
        "host": get_host_metrics(),
        "mesh": get_tailscale_nodes(),
        "services": services,
        "containers": get_docker_containers(),
        "mail": mail,
        "enrollments": [dict(r) for r in rows],
    })


@app.post("/api/test-email")
async def api_test_email(request: Request):
    user = _require_auth(request)
    if not user:
        raise HTTPException(status_code=401, detail="unauthorized")
    now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    ok, detail = send_system_email(
        subject=f"[HomeLAB Test] Verifikasi System Mail Hub ({now_str})",
        body_text=f"Halo {user},\n\nTest email dari {socket.gethostname()} berhasil diterima Mail Hub.\n",
    )
    return JSONResponse({"ok": ok, "detail": detail})


# --- Admin Node Invite & Authorization APIs ---
@app.post("/api/admin/invites")
async def create_invite(request: Request, payload: InviteCreate):
    if not _require_auth(request):
        raise HTTPException(status_code=401, detail="unauthorized")
    role = _validate_safe(payload.role, "role")
    invite_id = f"inv_{secrets.token_hex(4)}"
    raw_token = f"INV-{secrets.token_urlsafe(18)}"
    expires_at = int(time.time()) + payload.ttl_minutes * 60
    now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with _db() as conn:
        conn.execute(
            "INSERT INTO invites (id, token_hash, role, note, max_uses, used_count, expires_at, revoked, created_at) "
            "VALUES (?, ?, ?, ?, ?, 0, ?, 0, ?)",
            (invite_id, _sha256(raw_token), role, payload.note.strip(), payload.max_uses, expires_at, now_str),
        )
    send_system_email(
        subject=f"[Invite Created] Token bergabung baru (role: {role})",
        body_text=f"Admin membuat Invite Token baru.\n\nInvite ID : {invite_id}\nRole      : {role}\nCatatan   : {payload.note or '-'}\nBerlaku   : {payload.ttl_minutes} menit (maks {payload.max_uses} node)\n",
    )
    return JSONResponse({"invite_id": invite_id, "invite_token": raw_token, "role": role, "expires_at": expires_at})


@app.post("/api/admin/nodes/{node_id}/{action}")
async def decide_node(request: Request, node_id: str, action: str):
    if not _require_auth(request):
        raise HTTPException(status_code=401, detail="unauthorized")
    if action not in {"approve", "reject", "revoke"}:
        raise HTTPException(status_code=400, detail="invalid action")
    now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with _db() as conn:
        row = conn.execute("SELECT * FROM nodes WHERE id = ?", (node_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="node not found")
        if action == "approve":
            raw_node_token = f"NODE-{secrets.token_urlsafe(24)}"
            conn.execute(
                "UPDATE nodes SET status='APPROVED', node_token_hash=?, issued_token_once=?, decided_at=? WHERE id=?",
                (_sha256(raw_node_token), raw_node_token, now_str, node_id),
            )
            new_status = "APPROVED"
        elif action == "reject":
            conn.execute("UPDATE nodes SET status='REJECTED', node_token_hash=NULL, issued_token_once=NULL, decided_at=? WHERE id=?", (now_str, node_id))
            new_status = "REJECTED"
        else:
            conn.execute("UPDATE nodes SET status='REVOKED', node_token_hash=NULL, issued_token_once=NULL, decided_at=? WHERE id=?", (now_str, node_id))
            new_status = "REVOKED"
    send_system_email(
        subject=f"[Node {new_status}] {row['hostname']} ({row['role']})",
        body_text=f"Admin mengubah status otorisasi node.\n\nHostname    : {row['hostname']}\nRole        : {row['role']}\nTailscale IP: {row['tailscale_ip']}\nFingerprint : {row['fingerprint']}\nStatus Baru : {new_status}\nWaktu       : {now_str}\n",
    )
    return JSONResponse({"id": node_id, "hostname": row["hostname"], "status": new_status})


# --- Node Enrollment Endpoints (Called by 1-Step Installer; requires valid Invite Token!) ---
@app.post("/api/enroll/request")
async def enroll_request(request: Request, payload: EnrollRequest):
    client_ip = request.headers.get("x-forwarded-for") or (request.client.host if request.client else "unknown")
    _check_rate_limit(f"enroll:{client_ip}", max_hits=8, window_sec=60)

    hostname = _validate_safe(payload.hostname, "hostname")
    os_name = _validate_safe(payload.os_name, "os_name")
    arch = _validate_safe(payload.arch, "arch")
    ts_ip = _validate_safe(payload.tailscale_ip or "pending", "tailscale_ip")
    fp = _validate_safe(payload.fingerprint, "fingerprint")
    token_hash = _sha256(payload.invite_token.strip())
    now = int(time.time())
    now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    with _db() as conn:
        inv = conn.execute("SELECT * FROM invites WHERE token_hash = ?", (token_hash,)).fetchone()
        if not inv or inv["revoked"] or inv["expires_at"] < now or inv["used_count"] >= inv["max_uses"]:
            send_system_email(
                subject=f"[SECURITY ALERT] Permintaan join dengan Invite tidak valid dari {client_ip}",
                body_text=f"Percobaan enrollment ditolak (token tidak valid/kedaluwarsa).\nHostname: {hostname}\nSource IP: {client_ip}\n",
            )
            raise HTTPException(status_code=403, detail="Invite token tidak valid, sudah dipakai, atau kedaluwarsa.")

        node_id = f"node_{secrets.token_hex(6)}"
        poll_secret = secrets.token_urlsafe(24)
        conn.execute("UPDATE invites SET used_count = used_count + 1 WHERE id = ?", (inv["id"],))
        conn.execute(
            "INSERT INTO nodes (id, hostname, os_name, arch, tailscale_ip, fingerprint, role, status, invite_id, poll_secret_hash, requested_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, 'PENDING', ?, ?, ?)",
            (node_id, hostname, os_name, arch, ts_ip, fp, inv["role"], inv["id"], _sha256(poll_secret), now_str),
        )

    send_system_email(
        subject=f"[Approval Required] Node '{hostname}' meminta otorisasi bergabung",
        body_text=(
            f"Perangkat baru meminta bergabung ke HomeLAB Mesh dan MENUNGGU OTORISASI Anda di Control Center.\n\n"
            f"Hostname     : {hostname}\n"
            f"Role         : {inv['role']}\n"
            f"OS / Arch    : {os_name} / {arch}\n"
            f"Tailscale IP : {ts_ip}\n"
            f"Fingerprint  : {fp}\n"
            f"Buka Control Center -> klik Approve atau Reject.\n"
        ),
    )
    return JSONResponse({"node_id": node_id, "poll_secret": poll_secret, "status": "PENDING", "role": inv["role"]})


@app.get("/api/enroll/status/{node_id}")
async def enroll_status(request: Request, node_id: str):
    poll_secret = request.headers.get("X-Poll-Secret", "").strip()
    if not poll_secret:
        raise HTTPException(status_code=401, detail="missing poll secret")
    with _db() as conn:
        row = conn.execute("SELECT * FROM nodes WHERE id = ?", (node_id,)).fetchone()
        if not row or not hmac.compare_digest(row["poll_secret_hash"], _sha256(poll_secret)):
            raise HTTPException(status_code=403, detail="forbidden")
        if row["status"] == "APPROVED":
            issued = row["issued_token_once"]
            # Wipe cleartext token after first pickup so it is strictly delivered ONCE!
            if issued:
                conn.execute("UPDATE nodes SET issued_token_once = NULL WHERE id = ?", (node_id,))
            return JSONResponse({
                "status": "APPROVED",
                "node_id": row["id"],
                "role": row["role"],
                "node_token": issued or "",
                "config": {
                    "mail_hub_host": MESH_HUB_IP,
                    "mail_hub_port": 2525,
                    "mail_from": MAIL_FROM,
                    "mail_to": MAIL_TO,
                },
            })
        return JSONResponse({"status": row["status"]})


@app.post("/api/node/heartbeat")
async def node_heartbeat(payload: HeartbeatRequest):
    now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with _db() as conn:
        row = conn.execute("SELECT * FROM nodes WHERE id = ?", (payload.node_id,)).fetchone()
        if not row or row["status"] != "APPROVED" or not row["node_token_hash"]:
            raise HTTPException(status_code=403, detail="node not authorized or revoked")
        if not hmac.compare_digest(row["node_token_hash"], _sha256(payload.node_token)):
            raise HTTPException(status_code=403, detail="invalid node token")
        if payload.tailscale_ip and SAFE_STR.match(payload.tailscale_ip):
            conn.execute("UPDATE nodes SET last_heartbeat=?, tailscale_ip=? WHERE id=?", (now_str, payload.tailscale_ip, payload.node_id))
        else:
            conn.execute("UPDATE nodes SET last_heartbeat=? WHERE id=?", (now_str, payload.node_id))
    return JSONResponse({"ok": True, "status": "APPROVED"})
