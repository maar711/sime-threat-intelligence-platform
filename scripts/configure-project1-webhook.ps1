param(
    [string]$Project1Env = "",
    [string]$Project2Env = "",
    [string]$Secret = "",
    [string]$AllowedHosts = "host.docker.internal,localhost,127.0.0.1"
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot

if (-not $Project1Env) {
    $Project1Env = Join-Path (Split-Path -Parent $root) "soc-platform\.env"
}
if (-not $Project2Env) {
    $Project2Env = Join-Path $root ".env"
}

function Read-EnvValue([string]$Path, [string]$Name) {
    if (-not (Test-Path -LiteralPath $Path)) { return "" }
    $line = Get-Content -LiteralPath $Path | Where-Object { $_ -match "^$([regex]::Escape($Name))=" } | Select-Object -First 1
    if (-not $line) { return "" }
    return ($line -split "=", 2)[1].Trim()
}

if (-not $Secret) { $Secret = Read-EnvValue $Project2Env "P2_HANDOFF_SECRET" }
if (-not $Secret -or $Secret.Length -lt 32) {
    throw "No valid secret. Set P2_HANDOFF_SECRET in $Project2Env or pass -Secret."
}
if (-not (Test-Path -LiteralPath $Project1Env)) {
    throw "Project 1 .env not found at $Project1Env"
}

$backup = "$Project1Env.bak-" + (Get-Date -Format "yyyyMMddHHmmss")
Copy-Item -LiteralPath $Project1Env -Destination $backup
$lines = Get-Content -LiteralPath $Project1Env | Where-Object {
    $_ -notmatch "^HANDOFF_WEBHOOK_ALLOWED_HOSTS=" -and
    $_ -notmatch "^HANDOFF_WEBHOOK_SECRETS="
}
$secretJson = @{ project_2 = $Secret } | ConvertTo-Json -Compress
$lines += "HANDOFF_WEBHOOK_ALLOWED_HOSTS=$AllowedHosts"
$lines += "HANDOFF_WEBHOOK_SECRETS=$secretJson"

[System.IO.File]::WriteAllLines(
    (Resolve-Path -LiteralPath $Project1Env).Path,
    [string[]]$lines,
    [System.Text.UTF8Encoding]::new($false)
)

Write-Host "Patched: $Project1Env" -ForegroundColor Green
Write-Host "Backup:  $backup" -ForegroundColor Yellow
Write-Host "Restart Project 1 api so the sender reloads the configuration." -ForegroundColor Cyan
