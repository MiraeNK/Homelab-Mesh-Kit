# HomeLAB Mesh Kit — 1-Step Automated Installer for Windows PC / Laptop
# Jalankan di PowerShell (Run as Administrator):
#   & ([scriptblock]::Create((irm <RAW_REPO_URL>/install.ps1))) -Hub "https://<HUB>:9443" -Invite "INV-XXXX"
param(
    [Parameter(Mandatory=$true)][string]$Hub,
    [Parameter(Mandatory=$true)][string]$Invite,
    [int]$WaitSeconds = 600
)

$ErrorActionPreference = "Stop"
$Hub = $Hub.TrimEnd("/")
$NodeName = $env:COMPUTERNAME
$ConfigDir = "C:\ProgramData\HomeLAB"
New-Item -ItemType Directory -Force -Path $ConfigDir | Out-Null

Write-Host "=== HomeLAB Mesh Zero-Trust Node Enrollment (Windows) ===" -ForegroundColor Cyan

# 1. Ensure Tailscale
if (-not (Get-Command tailscale -ErrorAction SilentlyContinue)) {
    Write-Host "[1/4] Menginstal Tailscale via winget..." -ForegroundColor Yellow
    winget install --id Tailscale.Tailscale --exact --accept-source-agreements --accept-package-agreements
}
$TsIp = (tailscale ip -4 2>$null | Select-Object -First 1)
if (-not $TsIp) {
    Write-Host "[*] Login ke Tailscale terlebih dahulu..." -ForegroundColor Yellow
    tailscale up
    $TsIp = (tailscale ip -4 2>$null | Select-Object -First 1)
}
if (-not $TsIp) { $TsIp = "pending" }

# 2. Generate unique local node identity fingerprint
$KeyFile = Join-Path $ConfigDir "node_identity.key"
if (-not (Test-Path $KeyFile)) {
    $Bytes = New-Object byte[] 32
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($Bytes)
    [Convert]::ToBase64String($Bytes) | Set-Content -Path $KeyFile -Encoding ASCII
}
$Fingerprint = (Get-FileHash -Path $KeyFile -Algorithm SHA256).Hash.ToLower()

Write-Host "[2/4] Mengirim permintaan otorisasi ke $Hub..." -ForegroundColor Yellow
Write-Host "      Node: $NodeName | IP: $TsIp | Fingerprint: $($Fingerprint.Substring(0,20))..."

$BodyObj = @{
    invite_token = $Invite
    hostname     = $NodeName
    os_name      = "windows"
    arch         = $env:PROCESSOR_ARCHITECTURE.ToLower()
    tailscale_ip = $TsIp
    fingerprint  = $Fingerprint
}
$Resp = Invoke-RestMethod -Method Post -Uri "$Hub/api/enroll/request" -ContentType "application/json" -Body ($BodyObj | ConvertTo-Json)
$NodeId = $Resp.node_id
$PollSecret = $Resp.poll_secret

Write-Host "[3/4] MENUNGGU OTORISASI ADMIN di Control Center ($Hub)..." -ForegroundColor Magenta
Write-Host "      Minta Admin untuk klik [Approve] pada node '$NodeName'."

$Elapsed = 0
$Approved = $null
while ($Elapsed -lt $WaitSeconds) {
    Start-Sleep -Seconds 3
    $Elapsed += 3
    $StatusResp = Invoke-RestMethod -Method Get -Uri "$Hub/api/enroll/status/$NodeId" -Headers @{ "X-Poll-Secret" = $PollSecret }
    if ($StatusResp.status -eq "APPROVED") {
        $Approved = $StatusResp
        Write-Host "`n[+] OTORISASI DISETUJUI OLEH ADMIN!" -ForegroundColor Green
        break
    } elseif ($StatusResp.status -in @("REJECTED", "REVOKED")) {
        throw "Permintaan bergabung DITOLAK oleh Admin ($($StatusResp.status))."
    }
    Write-Host -NoNewline "."
}
if (-not $Approved) { throw "Timeout menunggu persetujuan Admin." }

# 4. Save approved config & mailer
Write-Host "[4/4] Menyimpan konfigurasi terotorisasi di $ConfigDir..." -ForegroundColor Yellow
@{
    HubUrl      = $Hub
    NodeId      = $Approved.node_id
    NodeRole    = $Approved.role
    NodeToken   = $Approved.node_token
    MailHubHost = $Approved.config.mail_hub_host
    MailHubPort = [int]$Approved.config.mail_hub_port
    MailFrom    = $Approved.config.mail_from
    MailTo      = $Approved.config.mail_to
} | ConvertTo-Json | Set-Content -Path "$ConfigDir\config.json" -Encoding UTF8

$MailerScript = @'
param([string]$Subject, [string]$Body)
$cfg = Get-Content "C:\ProgramData\HomeLAB\config.json" | ConvertFrom-Json
$msg = New-Object System.Net.Mail.MailMessage
$msg.From = "HomeLAB Windows ($env:COMPUTERNAME) <$($cfg.MailFrom)>"
$msg.To.Add($cfg.MailTo)
$msg.Subject = $Subject
$msg.Body = $Body
$smtp = New-Object System.Net.Mail.SmtpClient($cfg.MailHubHost, [int]$cfg.MailHubPort)
$smtp.Timeout = 5000
$smtp.Send($msg)
'@
Set-Content -Path "$ConfigDir\homelab-sendmail.ps1" -Value $MailerScript -Encoding UTF8

# Send authenticated heartbeat
$HbBody = @{ node_id = $Approved.node_id; node_token = $Approved.node_token; tailscale_ip = $TsIp } | ConvertTo-Json
try { Invoke-RestMethod -Method Post -Uri "$Hub/api/node/heartbeat" -ContentType "application/json" -Body $HbBody | Out-Null } catch {}

try {
    & "$ConfigDir\homelab-sendmail.ps1" `
        -Subject "[Node Active] $NodeName ($($Approved.role)) aktif di HomeLAB Mesh" `
        -Body "Perangkat Windows $NodeName ($TsIp) berhasil diotorisasi dan aktif di jaringan mesh."
} catch {}

Write-Host "=== Selesai! Node $NodeName resmi tergabung di HomeLAB Mesh ===" -ForegroundColor Green
