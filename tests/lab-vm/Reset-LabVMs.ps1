# Puts WEB01, FILE01 and Kali back to their snapshots and starts them.
$ErrorActionPreference = 'Stop'
$cfg = Import-PowerShellDataFile (Join-Path $PSScriptRoot 'Lab.config.psd1')
$vmrun = 'H:\VMware\vmrun.exe'
foreach ($name in 'WEB01', 'FILE01') {
    $vmx = Join-Path $cfg.VmRoot "$name\$name.vmx"
    & $vmrun -T ws revertToSnapshot $vmx Clean
    & $vmrun -T ws start $vmx nogui
}
& $vmrun -T ws revertToSnapshot $cfg.KaliVmx before-nemesiis-lab
& $vmrun -T ws start $cfg.KaliVmx gui
"Reset done"
