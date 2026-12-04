# Homelab-Mesh-Kit

Lightweight bootstrap toolkit for onboarding Linux and Windows devices into a private, invite-only mesh network, or deploying your own self-hosted hub.

## Prerequisites

- **Linux nodes:** Ubuntu / Debian / Raspberry Pi OS (`amd64` or `arm64`) with `sudo` access.
- **Windows nodes:** Windows 10/11 with PowerShell (Run as Administrator).
- **Self-hosted hub:** Linux host with Docker (`docker compose`) and Tailscale installed.

---

## How to Use

### 1. Join an Existing Mesh (Linux / Raspberry Pi)

Request an **Invite Token** and **Hub URL** from your network administrator, then run:

```bash
curl -fsSL https://raw.githubusercontent.com/MiraeNK/Homelab-Mesh-Kit/main/install.sh \
  | sudo bash -s -- --hub <HUB_URL> --invite <INVITE_TOKEN>
```

Keep the terminal open until the administrator approves your device. Configuration completes automatically once approved.

### 2. Join an Existing Mesh (Windows)

Open **PowerShell as Administrator** and run:

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/MiraeNK/Homelab-Mesh-Kit/main/install.ps1))) `
  -Hub "<HUB_URL>" `
  -Invite "<INVITE_TOKEN>"
```

Wait for administrator approval to finish setup automatically.

### 3. Deploy Your Own Hub (Self-Hosted)

```bash
git clone https://github.com/MiraeNK/Homelab-Mesh-Kit.git
cd Homelab-Mesh-Kit
sudo ./install.sh --init-hub --domain example.com --email admin@example.com
```

Save the generated credentials displayed at the end of the installation.

---

## Pre-Push Check

Before contributing or pushing changes, verify no private addresses or credentials are present:

```bash
./ops/security-scan.sh
```

## License

MIT — see [LICENSE](LICENSE).
