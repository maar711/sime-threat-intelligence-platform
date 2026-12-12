param(
    [string]$ApiBase = "http://127.0.0.1:8100",
    [string]$Secret = "",
    [string]$AdminUser = "",
    [string]$AdminPassword = ""
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$envPath = Join-Path $root ".env"

function Read-EnvValue([string]$Name, [string]$Fallback = "") {
    if (-not (Test-Path -LiteralPath $envPath)) { return $Fallback }
    $line = Get-Content -LiteralPath $envPath | Where-Object { $_ -match "^$([regex]::Escape($Name))=" } | Select-Object -First 1
    if (-not $line) { return $Fallback }
    return ($line -split "=", 2)[1].Trim()
}

if (-not $Secret) { $Secret = Read-EnvValue "P2_HANDOFF_SECRET" }
if (-not $AdminUser) { $AdminUser = Read-EnvValue "P2_ADMIN_USERNAME" "admin" }
if (-not $AdminPassword) { $AdminPassword = Read-EnvValue "P2_ADMIN_PASSWORD" "Admin12345" }
if (-not $Secret -or $Secret.Length -lt 32) {
    throw "P2_HANDOFF_SECRET is missing or shorter than 32 bytes. Set it in $envPath."
}

Write-Host "== Health ==" -ForegroundColor Cyan
$health = Invoke-RestMethod -Uri "$ApiBase/api/v1/health" -Method Get -TimeoutSec 10
$health | ConvertTo-Json -Depth 6

$runId = [Guid]::NewGuid().ToString("N").Substring(0, 10)
$now = [DateTimeOffset]::UtcNow
$lines = @()
for ($i = 0; $i -lt 6; $i++) {
    $event = [ordered]@{
        event_id      = "ps-$runId-$i"
        event_version = "1.0"
        "@timestamp"  = $now.AddSeconds(-10 + $i).ToString("yyyy-MM-ddTHH:mm:ssZ")
        event         = @{
            kind          = "event"
            category      = @("authentication")
            action        = "authentication_failure"
            outcome       = "failure"
            severity      = 10
            severity_label = "high"
        }
        message       = "Failed password for invalid user admin from 203.0.113.66"
        source        = @{ ip = "203.0.113.66" }
        destination   = @{ ip = "10.0.0.5"; port = 22 }
        host          = @{ name = "web-01"; ip = @("10.0.0.5") }
        user          = @{ name = "admin" }
        rule          = @{ id = "5710"; name = "sshd failed"; groups = @("authentication_failed") }
        collector     = @{ id = "powershell-test"; source_type = "linux" }
        pipeline      = @{
            parse_ok             = $true
            normalization_ok     = $true
            validation_status    = "valid"
            quality_score        = 95
            stages               = @("parse", "normalize", "validate")
        }
        tags          = @("powershell-test")
    }
    $lines += ($event | ConvertTo-Json -Depth 8 -Compress)
}
$bodyText = (($lines -join "`n") + "`n")
$bodyBytes = [System.Text.Encoding]::UTF8.GetBytes($bodyText)
$timestamp = [string]$now.ToUnixTimeSeconds()
$cursor = "ps-test-$runId"

$hmac = [System.Security.Cryptography.HMACSHA256]::new([System.Text.Encoding]::UTF8.GetBytes($Secret))
$prefixBytes = [System.Text.Encoding]::ASCII.GetBytes("$timestamp.$cursor.")
$stream = [System.IO.MemoryStream]::new()
$stream.Write($prefixBytes, 0, $prefixBytes.Length)
$stream.Write($bodyBytes, 0, $bodyBytes.Length)
$signature = "sha256=" + ([BitConverter]::ToString($hmac.ComputeHash($stream.ToArray()))).Replace("-", "").ToLowerInvariant()

Write-Host "`n== Signed batch ==" -ForegroundColor Cyan
$headers = @{
    "X-SOC-Timestamp"       = $timestamp
    "X-SOC-Next-Cursor"     = $cursor
    "X-SOC-Signature"       = $signature
    "X-SOC-Subscription-ID" = "powershell-test"
    "X-SOC-Event-Count"     = "$($lines.Count)"
    "X-SOC-Contract-Version" = "1.0"
}
$response = Invoke-RestMethod -Uri "$ApiBase/api/v1/ingest/webhook" -Method Post -Headers $headers -ContentType "application/x-ndjson" -Body $bodyBytes -TimeoutSec 30
$response | ConvertTo-Json -Depth 6

Write-Host "`n== Login ==" -ForegroundColor Cyan
$loginBody = @{ username = $AdminUser; password = $AdminPassword } | ConvertTo-Json
$login = Invoke-RestMethod -Uri "$ApiBase/api/v1/auth/login" -Method Post -ContentType "application/json" -Body $loginBody -TimeoutSec 10
$authHeaders = @{ Authorization = "Bearer $($login.access_token)" }

Write-Host "`n== Verification ==" -ForegroundColor Cyan
$events = Invoke-RestMethod -Uri "$ApiBase/api/v1/events?q=$runId&hours=1" -Headers $authHeaders -Method Get
$incidents = Invoke-RestMethod -Uri "$ApiBase/api/v1/incidents?hours=1&limit=10" -Headers $authHeaders -Method Get
$dashboard = Invoke-RestMethod -Uri "$ApiBase/api/v1/dashboard/overview" -Headers $authHeaders -Method Get

[ordered]@{
    run_id                = $runId
    accepted              = $response.accepted
    events_found_by_query = $events.total
    incidents_last_hour   = $incidents.total
    open_incidents        = $dashboard.kpis.incidents_open
    anomalies_24h         = $dashboard.kpis.anomalies_24h
    ioc_matches           = $dashboard.kpis.ioc_matches
} | ConvertTo-Json -Depth 4

if ($events.total -lt 6) {
    throw "Expected at least 6 events for run $runId, found $($events.total)."
}
Write-Host "`nHandoff verified successfully." -ForegroundColor Green
