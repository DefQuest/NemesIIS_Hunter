# Suspends the lab VMs to disk (not pause) so the host can be shut down and
# the run continued later. Run from a host shell:
#   powershell -ExecutionPolicy Bypass -File G:\Vms\NemesIIs_Lab\Build\Pause-Lab.ps1
#   ... -WhatIf   prints what would be suspended
# Only the three lab VMs are touched: WEB01, FILE01 and the Kali VM.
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
$running = @(& $vmrun -T ws list 2>$null | Where-Object { $_ -notmatch '^Total running VMs' })

foreach ($name in $vms.Keys) {
    $vmx = $vms[$name]
    if (-not (Test-Path -LiteralPath $vmx)) { throw "Missing $vmx" }
    $isRunning = @($running | Where-Object { (Normalize $_) -eq (Normalize $vmx) }).Count -gt 0
    if ($WhatIf) {
        if ($isRunning) { "Would suspend $name ($vmx)" } else { "$name is not running ($vmx)" }
        continue
    }
    if (-not $isRunning) { Say "$name is not running"; continue }
    Say "Suspending $name"
    $out = @(& $vmrun -T ws suspend $vmx 2>&1)
    if ($LASTEXITCODE -ne 0) { throw "vmrun suspend $name failed (exit $LASTEXITCODE): $($out -join ' ')" }
    $still = @(& $vmrun -T ws list 2>$null | Where-Object { $_.Trim() -and $_ -notmatch '^Total running VMs' -and (Normalize $_) -eq (Normalize $vmx) })
    if ($still.Count) { throw "$name is still listed as running after suspend." }
    Say "$name suspended"
}

if (-not $WhatIf) {
    $left = @(& $vmrun -T ws list 2>$null | Where-Object { $_.Trim() -and $_ -notmatch '^Total running VMs' })
    if ($left.Count) { Say "Still running: $($left -join '; ')" } else { Say 'No lab VM is running; state is on disk' }
}
