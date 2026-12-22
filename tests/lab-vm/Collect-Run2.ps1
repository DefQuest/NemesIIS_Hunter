# After the live run: KAPE collection + event/IIS/site collection on WEB01 and
# FILE01, copied back to G:\Vms\NemesIIs_Lab\Evidence.
# Run from a normal host PowerShell:
#   powershell -ExecutionPolicy Bypass -File G:\Vms\NemesIIs_Lab\Build\Collect-Run2.ps1
$ErrorActionPreference = 'Continue'
$cfg = Import-PowerShellDataFile (Join-Path $PSScriptRoot 'Lab.config.psd1')
$lab = Split-Path $PSScriptRoot -Parent
$pw = $cfg.AdminPassword
$kapeSrc = Join-Path $PSScriptRoot 'KAPE'
$cmdSrc = Join-Path $PSScriptRoot 'Run-KAPE.cmd'
$collectSrc = Join-Path $PSScriptRoot 'Setup\Collect-Evidence.ps1'
$mftSrc = Join-Path $PSScriptRoot 'Setup\Read-RawMft.ps1'
$log = Join-Path $lab 'Logs\collect-run2.log'
function Say($m) { $line = "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')  $m"; Write-Host $line; Add-Content -LiteralPath $log -Value $line }
function Invoke-Native([string]$Exe, [string[]]$ArgList) { $prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'; $out = @(& $Exe @ArgList 2>&1 | Out-String); $code = $LASTEXITCODE; $ErrorActionPreference = $prev; [PSCustomObject]@{ Code = $code; Out = $out } }
function Connect-Host([string]$ip) { Invoke-Native 'net.exe' @('use', "\\$ip\C$", '/delete') | Out-Null; $r = Invoke-Native 'net.exe' @('use', "\\$ip\C$", $pw, '/user:Administrator'); if ($r.Code -ne 0) { throw "net use \\$ip\C$ failed: $($r.Out)" } }
function Disconnect-Host([string]$ip) { Invoke-Native 'net.exe' @('use', "\\$ip\C$", '/delete') | Out-Null }

New-Item (Split-Path $log) -ItemType Directory -Force | Out-Null
Say 'Collect run2 starting'
$hosts = @(
    @{ Name = 'WEB01'; IP = $cfg.Machines.WEB01.IP },
    @{ Name = 'FILE01'; IP = $cfg.Machines.FILE01.IP }
)

# Stage scripts and KAPE on both guests, start KAPE tasks.
foreach ($h in $hosts) {
    $ip = $h.IP; $name = $h.Name
    Connect-Host $ip
    try {
        New-Item -ItemType Directory -Force -Path "\\$ip\C$\Lab\KAPE\Targets\Windows" | Out-Null
        Copy-Item -LiteralPath (Join-Path $kapeSrc 'kape.exe') -Destination "\\$ip\C$\Lab\KAPE\kape.exe" -Force
        Copy-Item -Path (Join-Path $kapeSrc 'Targets\Windows\*') -Destination "\\$ip\C$\Lab\KAPE\Targets\Windows\" -Force
        Copy-Item -LiteralPath $cmdSrc -Destination "\\$ip\C$\Lab\Run-KAPE.cmd" -Force
        Copy-Item -LiteralPath $collectSrc -Destination "\\$ip\C$\Lab\Collect-Evidence.ps1" -Force
        Copy-Item -LiteralPath $mftSrc -Destination "\\$ip\C$\Lab\Read-RawMft.ps1" -Force
        Remove-Item -LiteralPath "\\$ip\C$\Lab\kapeout" -Recurse -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath "\\$ip\C$\Lab\kape.zip", "\\$ip\C$\Lab\kape.log", "\\$ip\C$\Lab\collect.zip" -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath "\\$ip\C$\Lab\collect" -Recurse -Force -ErrorAction SilentlyContinue
    } finally { Disconnect-Host $ip }
    $r = Invoke-Native 'schtasks.exe' @('/s', $ip, '/u', 'Administrator', '/p', $pw, '/delete', '/tn', 'KapeCollect', '/f')
    $r = Invoke-Native 'schtasks.exe' @('/s', $ip, '/u', 'Administrator', '/p', $pw, '/create', '/tn', 'KapeCollect', '/tr', 'cmd /c C:\Lab\Run-KAPE.cmd', '/sc', 'once', '/st', '00:00', '/rl', 'highest', '/f')
    if ($r.Code -ne 0) { Say "$name KAPE task create failed: $($r.Out)" } else { Say "$name KAPE task created" }
    $r = Invoke-Native 'schtasks.exe' @('/s', $ip, '/u', 'Administrator', '/p', $pw, '/run', '/tn', 'KapeCollect')
    Say "$name KAPE task run exit=$($r.Code)"
}
# Wait for both KAPE zip logs.
$deadline = (Get-Date).AddMinutes(15)
foreach ($h in $hosts) {
    $ip = $h.IP; $name = $h.Name
    $done = $false
    while ((Get-Date) -lt $deadline) {
        Connect-Host $ip
        try {
            if (Test-Path -LiteralPath "\\$ip\C$\Lab\kape.log") {
                $txt = Get-Content -LiteralPath "\\$ip\C$\Lab\kape.log" -Raw -ErrorAction SilentlyContinue
                if ($txt -match 'ZIP_EXIT=') { $done = $true; Say "$name KAPE done: $(($txt -split "`r?`n" | Select-String 'KAPE_EXIT|ZIP_EXIT' | ForEach-Object { $_.Line.Trim() }) -join ' | ')" }
            }
        } finally { Disconnect-Host $ip }
        if ($done) { break }
        Start-Sleep -Seconds 5
    }
    if (-not $done) { Say "$name KAPE did not finish before deadline" }
}

# Copy KAPE outputs and run Collect-Evidence on both hosts.
foreach ($h in $hosts) {
    $ip = $h.IP; $name = $h.Name
    $evDir = Join-Path $lab "Evidence\$name"
    New-Item -ItemType Directory -Force -Path $evDir | Out-Null
    Connect-Host $ip
    try {
        if (Test-Path -LiteralPath "\\$ip\C$\Lab\kape.zip") {
            Copy-Item -LiteralPath "\\$ip\C$\Lab\kape.zip" -Destination (Join-Path $evDir 'kape.zip') -Force
            Say "$name copied kape.zip $((Get-Item -LiteralPath (Join-Path $evDir 'kape.zip')).Length) bytes"
        } else { Say "$name has no kape.zip" }
        if (Test-Path -LiteralPath "\\$ip\C$\Lab\kape.log") { Copy-Item -LiteralPath "\\$ip\C$\Lab\kape.log" -Destination (Join-Path $evDir 'kape.log') -Force }
    } finally { Disconnect-Host $ip }
    $r = Invoke-Native 'schtasks.exe' @('/s', $ip, '/u', 'Administrator', '/p', $pw, '/delete', '/tn', 'CollectEvidence', '/f')
    $r = Invoke-Native 'schtasks.exe' @('/s', $ip, '/u', 'Administrator', '/p', $pw, '/create', '/tn', 'CollectEvidence', '/tr', 'powershell -NoProfile -ExecutionPolicy Bypass -File C:\Lab\Collect-Evidence.ps1', '/sc', 'once', '/st', '00:00', '/rl', 'highest', '/f')
    if ($r.Code -ne 0) { Say "$name Collect task create failed: $($r.Out)" }
    $r = Invoke-Native 'schtasks.exe' @('/s', $ip, '/u', 'Administrator', '/p', $pw, '/run', '/tn', 'CollectEvidence')
    Say "$name Collect task run exit=$($r.Code)"
}
foreach ($h in $hosts) {
    $ip = $h.IP; $name = $h.Name
    $evDir = Join-Path $lab "Evidence\$name"
    $found = $false
    $last = -1L
    while ((Get-Date) -lt $deadline) {
        Connect-Host $ip
        try {
            if (Test-Path -LiteralPath "\\$ip\C$\Lab\collect.zip") {
                $sz = (Get-Item -LiteralPath "\\$ip\C$\Lab\collect.zip").Length
                if ($sz -gt 0 -and $sz -eq $last) {
                    Copy-Item -LiteralPath "\\$ip\C$\Lab\collect.zip" -Destination (Join-Path $evDir 'collect.zip') -Force
                    Copy-Item -LiteralPath "\\$ip\C$\Lab\collect\missing-logs.txt" -Destination (Join-Path $evDir 'missing-logs.txt') -Force -ErrorAction SilentlyContinue
                    $found = $true
                    Say "$name collect.zip copied $sz bytes"
                    break
                }
                $last = $sz
            }
        } finally { Disconnect-Host $ip }
        Start-Sleep -Seconds 4
    }
    if (-not $found) { Say "$name collect.zip not produced before deadline" }
}
Say 'Collect run2 done'
