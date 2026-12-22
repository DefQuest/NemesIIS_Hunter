# Collects the evidence of one lab machine into C:\Lab\collect and zips it.
# Runs as administrator, on WEB01 and on FILE01.
$ErrorActionPreference = 'Continue'
$root = 'C:\Lab\collect'
New-Item $root -ItemType Directory -Force | Out-Null
$missing = Join-Path $root 'missing-logs.txt'

# Event logs. A missing log is skipped with a note.
$logs = 'Security', 'Microsoft-Windows-Sysmon/Operational', 'System', 'Application', 'Windows PowerShell',
'Microsoft-Windows-PowerShell/Operational', 'Microsoft-Windows-TaskScheduler/Operational',
'Microsoft-Windows-Bits-Client/Operational'
foreach ($log in $logs) {
    $name = $log -replace '[/\\]', '%4'
    & "$env:SystemRoot\System32\wevtutil.exe" epl $log (Join-Path $root "$name.evtx") 2>$null
    if (-not (Test-Path (Join-Path $root "$name.evtx"))) { Add-Content $missing $log }
}

function Copy-Tree($from, $to) {
    if (Test-Path -LiteralPath $from) { robocopy $from $to /E /NFL /NDL /NJH /NJS /R:1 /W:1 | Out-Null }
}
Copy-Tree 'C:\inetpub\logs\LogFiles' (Join-Path $root 'IIS')
Copy-Tree 'C:\Windows\System32\LogFiles\HTTPERR' (Join-Path $root 'HTTPERR')
Copy-Tree 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files' (Join-Path $root 'TempAspNet')
Copy-Tree 'C:\Windows\System32\inetsrv\config' (Join-Path $root 'inetsrv-config')
# Site config (contains the live machineKey), backups, and lab audit/patch notes.
New-Item -ItemType Directory -Force -Path (Join-Path $root 'Site') | Out-Null
Copy-Item -LiteralPath 'C:\inetpub\elhawamdeya\web.config' -Destination (Join-Path $root 'Site\web.config') -Force -ErrorAction SilentlyContinue
if (Test-Path 'C:\Backups') { Copy-Tree 'C:\Backups' (Join-Path $root 'Backups') }
New-Item -ItemType Directory -Force -Path (Join-Path $root 'Lab') | Out-Null
foreach ($f in 'admin-access.log', 'it-hassan-patch.txt', 'run-error.txt', 'prep.log') {
    if (Test-Path (Join-Path 'C:\Lab' $f)) { Copy-Item -LiteralPath (Join-Path 'C:\Lab' $f) -Destination (Join-Path $root "Lab\$f") -Force -ErrorAction SilentlyContinue }
}

# The raw $MFT (WEB01 only writes it, but it is harmless to try on FILE01).
& (Join-Path $PSScriptRoot 'Read-RawMft.ps1')

# Amcache: a normal copy first, then one that allows the hive to be in use.
$amcache = 'C:\Windows\AppCompat\Programs\Amcache.hve'
try { Copy-Item -LiteralPath $amcache -Destination (Join-Path $root 'Amcache.hve') -Force -ErrorAction Stop }
catch {
    try {
        $in = [IO.File]::Open($amcache, 'Open', 'Read', 'ReadWrite')
        $out = [IO.File]::Create((Join-Path $root 'Amcache.hve'))
        $in.CopyTo($out); $out.Dispose(); $in.Dispose()
    } catch { Add-Content $missing "Amcache.hve: $($_.Exception.Message)" }
}

Compress-Archive -Path $root -DestinationPath 'C:\Lab\collect.zip' -Force
"Collected to C:\Lab\collect.zip"
