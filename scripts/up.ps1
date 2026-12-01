$ErrorActionPreference = 'Stop'
$rootDir = Split-Path -Parent $PSScriptRoot
Set-Location $rootDir

$envFile = Join-Path $rootDir '.env'
$exampleFile = Join-Path $rootDir '.env.example'
if (-not (Test-Path -LiteralPath $envFile)) {
    Copy-Item -LiteralPath $exampleFile -Destination $envFile
}
$lines = [System.Collections.Generic.List[string]]::new()
foreach ($line in [System.IO.File]::ReadAllLines($envFile)) { $lines.Add($line) }

function Get-Setting([string]$name) {
    $processValue = [Environment]::GetEnvironmentVariable($name, 'Process')
    if (-not [string]::IsNullOrWhiteSpace($processValue)) { return $processValue }
    foreach ($line in $lines) {
        if ($line.StartsWith("$name=")) { return $line.Substring($name.Length + 1) }
    }
    return ''
}

function Set-Setting([string]$name, [string]$value) {
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($lines[$i].StartsWith("$name=")) {
            $lines[$i] = "$name=$value"
            return
        }
    }
    $lines.Add("$name=$value")
}

function New-HexSecret([int]$byteCount) {
    $bytes = New-Object byte[] $byteCount
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    return ([BitConverter]::ToString($bytes) -replace '-', '').ToLowerInvariant()
}

$accessKey = Get-Setting 'WAF_ACCESS_KEY'
$secretKey = Get-Setting 'WAF_SECRET_KEY'
$sessionPassword = Get-Setting 'NUXT_SESSION_PASSWORD'
$consoleEnabled = (Get-Setting 'console_enabled').ToLowerInvariant()
$consoleHost = Get-Setting 'CONSOLE_HOST'
$webxtraVersion = Get-Setting 'WEBXTRA_VERSION'
if ([string]::IsNullOrWhiteSpace($webxtraVersion)) { $webxtraVersion = Get-Setting 'O3_VERSION' }
$upstreamUrl = Get-Setting 'WAF_UPSTREAM_URL'
$wafBind = Get-Setting 'WAF_BIND'
$wafPort = Get-Setting 'WAF_PORT'
if ([string]::IsNullOrWhiteSpace($accessKey)) { $accessKey = "webxtra_$(New-HexSecret 24)" }
if ([string]::IsNullOrWhiteSpace($secretKey)) { $secretKey = New-HexSecret 32 }
if ([string]::IsNullOrWhiteSpace($sessionPassword)) { $sessionPassword = New-HexSecret 32 }
if ([string]::IsNullOrWhiteSpace($consoleEnabled)) { $consoleEnabled = 'true' }
if ([string]::IsNullOrWhiteSpace($consoleHost)) { $consoleHost = 'console.localhost' }
if ([string]::IsNullOrWhiteSpace($webxtraVersion)) { $webxtraVersion = '0.1.0-alpha.1' }
if ([string]::IsNullOrWhiteSpace($upstreamUrl)) { $upstreamUrl = 'http://host.docker.internal:3000' }
if ([string]::IsNullOrWhiteSpace($wafBind)) { $wafBind = '127.0.0.1' }
if ([string]::IsNullOrWhiteSpace($wafPort)) { $wafPort = '8080' }

if ($accessKey -notmatch '^[A-Za-z0-9_-]{16,128}$') { throw 'Invalid WAF_ACCESS_KEY format.' }
if ($secretKey -notmatch '^[A-Za-z0-9_-]{32,256}$') { throw 'WAF_SECRET_KEY must be 32-256 URL-safe characters.' }
if ($sessionPassword -notmatch '^[A-Za-z0-9_-]{32,256}$') { throw 'NUXT_SESSION_PASSWORD must be 32-256 URL-safe characters.' }
if ($consoleEnabled -notin @('true', 'false')) { throw 'CONSOLE_ENABLED must be true or false.' }
if ($consoleHost -notmatch '^[A-Za-z0-9.-]+$') { throw 'CONSOLE_HOST must be a hostname without a port.' }

Set-Setting 'WAF_ACCESS_KEY' $accessKey
Set-Setting 'WAF_SECRET_KEY' $secretKey
Set-Setting 'NUXT_SESSION_PASSWORD' $sessionPassword
Set-Setting 'CONSOLE_HOST' $consoleHost
Set-Setting 'console_enabled' $consoleEnabled
Set-Setting 'WEBXTRA_VERSION' $webxtraVersion
Set-Setting 'WAF_UPSTREAM_URL' $upstreamUrl
Set-Setting 'WAF_BIND' $wafBind
Set-Setting 'WAF_PORT' $wafPort
[System.IO.File]::WriteAllLines($envFile, $lines.ToArray(), [System.Text.UTF8Encoding]::new($false))

& docker compose --env-file $envFile up --build -d waf
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

if ($consoleEnabled -eq 'true') {
    & docker compose --env-file $envFile --profile console up --build -d console
} else {
    & docker compose --env-file $envFile --profile console rm --stop --force console
}
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Write-Host "Webxtra WAF: http://localhost:$wafPort"
if ($consoleEnabled -eq 'true') { Write-Host "Webxtra Console: http://$consoleHost`:$wafPort" }
else { Write-Host 'Webxtra Console: disabled' }
Write-Host 'Credentials are saved in .env.'
