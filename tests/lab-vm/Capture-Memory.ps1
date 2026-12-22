# Captures WEB01 memory with a live VMware snapshot and copies the frozen
# snapshot .vmem + .vmsn into Evidence as memory.vmem + memory.vmsn.
# The VM keeps running, so no suspend/resume delay is needed.
#   powershell -ExecutionPolicy Bypass -File G:\Vms\NemesIIs_Lab\Build\Capture-Memory.ps1
#   ... -WhatIf   prints the plan and changes nothing
param([switch]$WhatIf)
$ErrorActionPreference = 'Stop'

$cfg = Import-PowerShellDataFile (Join-Path $PSScriptRoot 'Lab.config.psd1')
$lab = Split-Path $PSScriptRoot -Parent
$vmrun = 'H:\VMware\vmrun.exe'
$vmx = Join-Path $cfg.VmRoot 'WEB01\WEB01.vmx'
$vmDir = Split-Path $vmx
$destDir = Join-Path $lab 'Evidence\WEB01'
$destVmem = Join-Path $destDir 'memory.vmem'
$destVmsn = Join-Path $destDir 'memory.vmsn'
$log = Join-Path $lab 'Logs\memory-capture.txt'
$snapFile = Join-Path $lab 'Logs\memory-snapshot-name.txt'

if (-not (Test-Path -LiteralPath $vmx)) { throw "Missing $vmx." }
if (-not (Test-Path -LiteralPath $vmrun)) { throw "Missing $vmrun." }
New-Item $destDir -ItemType Directory -Force | Out-Null
New-Item (Split-Path $log) -ItemType Directory -Force | Out-Null

function Say($m) {
    $line = "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')  $m"
    Write-Host $line
    if (-not $WhatIf) { Add-Content -LiteralPath $log -Value $line }
}

$ver = (Get-Item -LiteralPath $vmrun).VersionInfo.FileVersion
$snapName = "mem-capture-$((Get-Date).ToUniversalTime().ToString('yyyyMMdd-HHmmss'))"
if ($WhatIf) {
    "vmrun version: $ver"
    "Would take live memory snapshot '$snapName' of $vmx, copy the new snapshot .vmem/.vmsn to $destVmem and $destVmsn, and leave the VM running."
    return
}

$vmList = @(& $vmrun -T ws list 2>$null)
$norm = $vmx -replace '\\', '/'
$running = @($vmList | Where-Object { ($_ -replace '\\', '/') -eq $norm }).Count -gt 0
if (-not $running) { throw 'WEB01 is not running; live snapshot capture needs a running VM.' }
Say "vmrun $ver; WEB01 running = True; snapshot=$snapName"

$beforeVmem = @(Get-ChildItem -LiteralPath $vmDir -Filter '*.vmem' -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
$beforeVmsn = @(Get-ChildItem -LiteralPath $vmDir -Filter '*.vmsn' -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })

& $vmrun -T ws snapshot $vmx $snapName | Out-Null
if ($LASTEXITCODE -ne 0) { throw "vmrun snapshot failed (exit $LASTEXITCODE)" }
Say "Snapshot '$snapName' created; waiting for new .vmem/.vmsn"
$newVmem = $null; $newVmsn = $null
for ($i = 0; $i -lt 30; $i++) {
    Start-Sleep -Seconds 2
    $newVmem = Get-ChildItem -LiteralPath $vmDir -Filter '*.vmem' -ErrorAction SilentlyContinue | Where-Object { $beforeVmem -notcontains $_.FullName } | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1
    $newVmsn = Get-ChildItem -LiteralPath $vmDir -Filter '*.vmsn' -ErrorAction SilentlyContinue | Where-Object { $beforeVmsn -notcontains $_.FullName } | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1
    if ($newVmem -and $newVmsn -and $newVmem.Length -gt 0 -and $newVmsn.Length -gt 0) { break }
}
if (-not $newVmem -or -not $newVmsn) { throw "New snapshot .vmem/.vmsn files did not appear in $vmDir" }
$lastMem = -1L; $lastSn = -1L
for ($i = 0; $i -lt 60; $i++) {
    Start-Sleep -Seconds 2
    $s1 = $newVmem.Length; $s2 = $newVmsn.Length
    if ($s1 -gt 0 -and $s2 -gt 0 -and $s1 -eq $lastMem -and $s2 -eq $lastSn) { break }
    $lastMem = $s1; $lastSn = $s2
}
Say "Snapshot files: $($newVmem.Name) ($($newVmem.Length) bytes), $($newVmsn.Name) ($($newVmsn.Length) bytes)"

# Ensure only one metadata pair exists beside memory.vmem.
Remove-Item -LiteralPath (Join-Path $destDir 'memory.vmss') -Force -ErrorAction SilentlyContinue
Copy-Item -LiteralPath $newVmem.FullName -Destination $destVmem -Force
Copy-Item -LiteralPath $newVmsn.FullName -Destination $destVmsn -Force
$h1 = (Get-FileHash -LiteralPath $destVmem -Algorithm SHA256).Hash
$h2 = (Get-FileHash -LiteralPath $destVmsn -Algorithm SHA256).Hash
Set-Content -LiteralPath $snapFile -Value $snapName
Say "Copied memory.vmem ($((Get-Item -LiteralPath $destVmem).Length) bytes) SHA256 $h1"
Say "Copied memory.vmsn ($((Get-Item -LiteralPath $destVmsn).Length) bytes) SHA256 $h2"
Say "Snapshot name recorded: $snapName"
Say 'DONE'
