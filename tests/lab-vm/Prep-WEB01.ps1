# Pre-run cleanup on WEB01 for the second-generation live lab run.
# Runs as Administrator on WEB01. Removes staging artifacts and old compiled
# pages/logs so the live evidence has a clean starting point.
$ErrorActionPreference = 'Continue'
$log = 'C:\Lab\prep.log'
function Say($m) { $line = "$(Get-Date -Format o)  $m"; Add-Content -LiteralPath $log -Value $line; Write-Host $line }
Say "WEB01 prep starting user=$env:USERNAME"
try {
    $appcmd = "$env:windir\system32\inetsrv\appcmd.exe"
    $root = 'C:\inetpub\elhawamdeya'
    # staging/lab artifact files
    foreach ($f in 'admin-access.log', 'run-error.txt', 'it-hassan-patch.txt', 'godzilla-diag.txt', 'site-deploy.txt', 'lab-secrets-check.txt') {
        Remove-Item -LiteralPath (Join-Path 'C:\Lab' $f) -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path 'C:\Backups') { Get-ChildItem 'C:\Backups' -Filter 'elhawamdeya-backup-*.zip' -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue }
    $tempFiles = 'oaaaa1.txt', 'upd.exe', 'Finance.zip', 'c.dat', 'bits.exe', 's.txt', 'b.txt', 'obbbb1.txt', 'obbbb2.txt'
    foreach ($f in $tempFiles) { Remove-Item -LiteralPath (Join-Path 'C:\Windows\Temp' $f) -Force -ErrorAction SilentlyContinue }
    Remove-Item -LiteralPath 'C:\Windows\Temp\staging' -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath (Join-Path $root 'updates.aspx') -Force -ErrorAction SilentlyContinue
    if (-not (Test-Path (Join-Path $root 'Lab.aspx'))) { Say 'WARNING: Lab.aspx missing before run' }
    if (-not (Test-Path (Join-Path $root 'web.config'))) { Say 'WARNING: web.config missing before run' }

    # stop IIS, clear old compiled cache and all IIS/HTTPERR logs, then start clean
    Say 'Stopping IIS'
    & iisreset.exe /stop | Out-Null
    Start-Sleep -Seconds 3
    Get-ChildItem -Path 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files' -Force -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
    Get-ChildItem -Path 'C:\inetpub\logs\LogFiles' -Force -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
    Get-ChildItem -Path 'C:\Windows\System32\LogFiles\HTTPERR' -Force -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
    Say 'Starting IIS'
    & iisreset.exe /start | Out-Null
    Start-Sleep -Seconds 3

    # Warm the site so the new temp compilation folder exists before planting.
    foreach ($p in '/Default.aspx', '/ar/Default.aspx', '/News.aspx', '/Services.aspx', '/About.aspx') {
        $code = (& "$env:windir\System32\curl.exe" -s -o NUL -w '%{http_code}' -H 'Host: elhawamdeya.com' ("http://127.0.0.1" + $p) 2>$null)
        Say "warm $p -> $code"
    }
    $lab = (& "$env:windir\System32\curl.exe" -s -o NUL -w '%{http_code}' -H 'Host: elhawamdeya.com' 'http://127.0.0.1/Lab.aspx?step=0' 2>$null)
    Say "Lab.aspx?step=0 -> $lab"
    $appcmdOut = & $appcmd list apppool ElhawamdeyaPool 2>&1
    Say ("apppool: " + (($appcmdOut | Out-String).Trim() -replace '\s+', ' '))
    Say 'DONE'
} catch {
    Say "ERROR: $_"
    exit 1
}
