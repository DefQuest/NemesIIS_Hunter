# Resumes the lab VMs after Pause-Lab.ps1. Run from a host shell:
#   powershell -ExecutionPolicy Bypass -File G:\Vms\NemesIIs_Lab\Build\Resume-Lab.ps1
#   ... -WhatIf   prints what would be resumed
# It only starts the three lab VMs and reports their state. It does not start
# any attack, evidence collection or timed step.
param([switch]$WhatIf)
$ErrorActionPreference = 'Stop'

$cfg = Import-PowerShellDataFile (Join-Path $PSScriptRoot 'Lab.config.psd1')
$lab = Split-Path $PSScriptRoot -Parent
$vmrun = 'H:\VMware\vmrun.exe'
$log = Join-Path $lab 'Logs\pause-resume.log'

$vms = [ordered]@{
    WEB01  = (Join-Path $cfg.VmRoot 'WEB01\WEB01.vmx')
    FILE01 = (Join-Path $cfg.VmRoot 'FILE01\FILE01.vmx')
    Kali   = $cfg.KaliVmx
}

function Say($m) {
    $line = "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')  $m"
    Write-Host $line
    if (-not $WhatIf) { Add-Content -LiteralPath $log -Value $line }
}
function Normalize([string]$p) { ($p -replace '/', '\').Trim().ToLowerInvariant() }

New-Item (Split-Path $log) -ItemType Directory -Force | Out-Null
$running = @(& $vmrun -T ws list 2>$null | Where-Object { $_.Trim() -and $_ -notmatch '^Total running VMs' })

foreach ($name in $vms.Keys) {
    $vmx = $vms[$name]
    if (-not (Test-Path -LiteralPath $vmx)) { throw "Missing $vmx" }
    $isRunning = @($running | Where-Object { (Normalize $_) -eq (Normalize $vmx) }).Count -gt 0
    if ($WhatIf) {
        if ($isRunning) { "$name is already running ($vmx)" } else { "Would start $name ($vmx)" }
        continue
    }
    if ($isRunning) { Say "$name is already running"; continue }
    Say "Starting $name"
    $out = @(& $vmrun -T ws start $vmx nogui 2>&1)
    if ($LASTEXITCODE -ne 0) { throw "vmrun start $name failed (exit $LASTEXITCODE): $($out -join ' ')" }
    Say "$name start requested"
}

if (-not $WhatIf) {
    & $vmrun -T ws list
    Write-Host ''
    Write-Host "Read $lab\Logs\LAB-STATE.md for the next action."
}
