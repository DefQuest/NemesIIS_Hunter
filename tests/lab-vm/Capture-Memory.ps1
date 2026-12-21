# Captures the memory of WEB01 with vmrun: suspend, copy the .vmem into
# Evidence, then resume. Run from a host shell:
#   powershell -ExecutionPolicy Bypass -File G:\Vms\NemesIIs_Lab\Build\Capture-Memory.ps1
#   ... -WhatIf   prints the plan and changes nothing
# The copy is a real RAM image of the lab VM. Nothing is installed, and no
# other VM (in particular no FOR508 machine) is touched.
param([switch]$WhatIf)
$ErrorActionPreference = 'Stop'

$cfg = Import-PowerShellDataFile (Join-Path $PSScriptRoot 'Lab.config.psd1')
$lab = Split-Path $PSScriptRoot -Parent
$vmrun = 'H:\VMware\vmrun.exe'
$vmx = Join-Path $cfg.VmRoot 'WEB01\WEB01.vmx'
$vmem = [IO.Path]::ChangeExtension($vmx, 'vmem')
$vmDir = Split-Path $vmx
$destDir = Join-Path $lab 'Evidence\WEB01'
$dest = Join-Path $destDir 'memory.vmem'
$log = Join-Path $lab 'Logs\memory-capture.txt'

if (-not (Test-Path -LiteralPath $vmx)) { throw "Missing $vmx. Run Build-LabVMs.ps1 first." }
if (-not (Test-Path -LiteralPath $vmrun)) { throw "Missing $vmrun." }
New-Item $destDir -ItemType Directory -Force | Out-Null
New-Item (Split-Path $log) -ItemType Directory -Force | Out-Null

function Say($m) {
    $line = "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')  $m"
    Write-Host $line
    if (-not $WhatIf) { Add-Content -LiteralPath $log -Value $line }
}

$ver = (Get-Item -LiteralPath $vmrun).VersionInfo.FileVersion
if ($WhatIf) {
    "vmrun version: $ver"
    "Would suspend $vmx, copy $vmem to $dest, and resume the VM."
    return
}

$vmList = @(& $vmrun -T ws list 2>$null)
$norm = $vmx -replace '\\', '/'
$running = @($vmList | Where-Object { ($_ -replace '\\', '/') -eq $norm }).Count -gt 0
Say "vmrun $ver; WEB01 running = $running"

$suspendedByUs = $false
try {
    if ($running) {
        Say 'Suspending WEB01'
        & $vmrun -T ws suspend $vmx | Out-Null
        $suspendedByUs = $true
    }
    if (-not (Test-Path -LiteralPath $vmem)) {
        # The suspended memory may keep VMware's UUID name; take the newest non-snapshot .vmem.
        $cand = Get-ChildItem -LiteralPath $vmDir -Filter '*.vmem' -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -notlike '*Snapshot*' } | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1
        if ($cand) { $vmem = $cand.FullName }
    }
    if (-not (Test-Path -LiteralPath $vmem)) { throw "No .vmem appeared in $vmDir after suspend." }

    # Wait until the size stops changing: the image is complete before copy.
    $last = -1L
    for ($i = 0; $i -lt 60; $i++) {
        Start-Sleep -Seconds 2
        $size = (Get-Item -LiteralPath $vmem).Length
        if ($size -gt 0 -and $size -eq $last) { break }
        $last = $size
    }
    Say "Suspended image is $size bytes"

    Copy-Item -LiteralPath $vmem -Destination $dest -Force
    $hash = (Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash
    Say "Copied to $dest"
    Say "SHA256 $hash"
} finally {
    # Always bring the machine back, even if the copy failed.
    Say 'Resuming WEB01'
    & $vmrun -T ws start $vmx | Out-Null
}
