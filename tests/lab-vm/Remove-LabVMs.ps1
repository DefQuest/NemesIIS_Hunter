# Removes WEB01 and FILE01. Keeps Build, Logs, Evidence and Results.
$ErrorActionPreference = 'Continue'
$cfg = Import-PowerShellDataFile (Join-Path $PSScriptRoot 'Lab.config.psd1')
$vmrun = 'H:\VMware\vmrun.exe'
foreach ($name in 'WEB01', 'FILE01') {
    $vmx = Join-Path $cfg.VmRoot "$name\$name.vmx"
    & $vmrun -T ws stop $vmx hard 2>$null
    & $vmrun -T ws deleteVM $vmx 2>$null
    if (Test-Path (Join-Path $cfg.VmRoot $name)) { Remove-Item (Join-Path $cfg.VmRoot $name) -Recurse -Force }
}
"Removed WEB01 and FILE01"
