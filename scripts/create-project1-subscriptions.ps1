param(
    [string]$Project1Api = "http://localhost:8000",
    [string]$AdminUser = "admin",
    [string]$AdminPassword = "",
    [string]$Project2Url = "http://host.docker.internal:8100/api/v1/ingest/webhook",
    [string]$SecretRef = "project_2"
)

$ErrorActionPreference = "Stop"
$loginBody = @{ username = $AdminUser; password = $AdminPassword } | ConvertTo-Json
$login = Invoke-RestMethod -Uri "$Project1Api/api/v1/auth/login" -Method Post -ContentType "application/json" -Body $loginBody
$headers = @{ Authorization = "Bearer $($login.access_token)" }

Write-Host "Authenticated to Project 1 as $AdminUser." -ForegroundColor Green

$existing = Invoke-RestMethod -Uri "$Project1Api/api/v1/handoff/subscriptions?include_inactive=true" -Headers $headers -Method Get

$specs = @(
    @{
        name       = "project-2-events"
        consumer   = "project_2"
        channel    = "webhook"
        resource   = "events"
        format     = "full"
        filters    = @{}
        target_url = $Project2Url
        secret_ref = $SecretRef
    },
    @{
        name       = "project-2-alerts"
        consumer   = "project_2"
        channel    = "webhook"
        resource   = "alerts"
        format     = "full"
        filters    = @{}
        target_url = $Project2Url
        secret_ref = $SecretRef
    }
)

foreach ($spec in $specs) {
    $match = $existing | Where-Object { $_.name -eq $spec.name } | Select-Object -First 1
    if ($match) {
        Write-Host "Exists: $($spec.name) ($($match.id))" -ForegroundColor Yellow
        continue
    }
    $body = $spec | ConvertTo-Json -Depth 6
    $created = Invoke-RestMethod -Uri "$Project1Api/api/v1/handoff/subscriptions" -Method Post -Headers $headers -ContentType "application/json" -Body $body
    Write-Host "Created: $($spec.name) ($($created.id))" -ForegroundColor Green
}

Write-Host @"

Next steps:
1. Ensure Project 1 .env contains:
   HANDOFF_WEBHOOK_ALLOWED_HOSTS=host.docker.internal,localhost,127.0.0.1
   HANDOFF_WEBHOOK_SECRETS={"$SecretRef":"<same P2_HANDOFF_SECRET>"}
2. Restart Project 1 api so the new secrets and hosts are loaded.
3. Run scripts/configure-project1-webhook.ps1 to patch .env safely.
4. Trigger a replay from Project 1 or wait for the next live batch.
"@ -ForegroundColor Cyan
