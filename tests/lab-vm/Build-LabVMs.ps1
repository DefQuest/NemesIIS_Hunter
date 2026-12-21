# Creates WEB01 and FILE01 and installs Windows in them from the unattended ISOs.
# Run as administrator:  powershell -ExecutionPolicy Bypass -File G:\Vms\NemesIIs_Lab\Build\Build-LabVMs.ps1
#   -WhatIf  prints the plan and changes nothing
# Takes about 1 hour; the log is G:\Vms\NemesIIs_Lab\Logs\build-log.txt.
param([switch]$WhatIf)
$ErrorActionPreference = 'Stop'
$cfg = Import-PowerShellDataFile (Join-Path $PSScriptRoot 'Lab.config.psd1')
$lab = Split-Path $PSScriptRoot -Parent
$vmrun = 'H:\VMware\vmrun.exe'
$vdisk = 'H:\VMware\vmware-vdiskmanager.exe'
$log = Join-Path $lab 'Logs\build-log.txt'
function Log($m) { $line = "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')  $m"; Write-Host $line; Add-Content -LiteralPath $log -Value $line }
function Test-VmRunning {
    param($vmx)
    $want = $vmx -replace '\\', '/'
    @(& $vmrun -T ws list 2>$null | Where-Object { ($_ -replace '\\', '/') -eq $want }).Count -gt 0
}

New-Item (Split-Path $log) -ItemType Directory -Force | Out-Null
$netIp = (Get-NetIPAddress -InterfaceAlias 'VMware Network Adapter VMnet1' -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1).IPAddress
if (-not $WhatIf -and $netIp -ne '10.0.0.1') { throw "The VMnet1 host adapter is '$netIp', not 10.0.0.1. Fix the network first (see the plan, Task 11)." }

$plan = foreach ($name in 'WEB01', 'FILE01') {
    $m = $cfg.Machines[$name]
    $dir = Join-Path $cfg.VmRoot $name
    [PSCustomObject]@{ Name = $name; Dir = $dir; Disk = (Join-Path $dir "$name.vmdk"); Vmx = (Join-Path $dir "$name.vmx"); IP = $m.IP; Mem = $m.MemoryMB; CPUs = $m.CPUs; GB = $m.DiskGB; Boot = (Join-Path $PSScriptRoot "$name-boot.iso") }
}
if ($WhatIf) { $plan | Select-Object Name, Vmx, IP, Mem, CPUs, GB | Format-Table -AutoSize | Out-String | Write-Host; "Would create the disks and .vmx files, start both machines, wait for the Windows install, and snapshot them as 'Clean'."; return }

Log 'Lab build started'
foreach ($v in $plan) {
    if (-not (Test-Path $v.Boot)) { throw "Missing $($v.Boot). Run New-LabBootIso.ps1 -Machine $($v.Name) first." }
    New-Item $v.Dir -ItemType Directory -Force | Out-Null
    if (-not (Test-Path $v.Disk)) { Log "Creating the $($v.GB) GB disk of $($v.Name)"; & $vdisk -c -s "$($v.GB)GB" -a lsilogic -t 0 $v.Disk | Out-Null }
    $vmx = @"
.encoding = "windows-1252"
config.version = "8"
virtualHW.version = "21"
displayName = "$($v.Name)"
guestOS = "windows9srv-64"
firmware = "bios"
memsize = "$($v.Mem)"
numvcpus = "$($v.CPUs)"
pciBridge0.present = "TRUE"
pciBridge4.present = "TRUE"
pciBridge4.virtualDev = "pcieRootPort"
pciBridge4.functions = "8"
pciBridge5.present = "TRUE"
pciBridge5.virtualDev = "pcieRootPort"
pciBridge5.functions = "8"
pciBridge6.present = "TRUE"
pciBridge6.virtualDev = "pcieRootPort"
pciBridge6.functions = "8"
pciBridge7.present = "TRUE"
pciBridge7.virtualDev = "pcieRootPort"
pciBridge7.functions = "8"
scsi0.present = "TRUE"
scsi0.virtualDev = "lsisas1068"
scsi0:0.present = "TRUE"
scsi0:0.fileName = "$($v.Disk)"
scsi0:0.deviceType = "disk"
ethernet0.present = "TRUE"
ethernet0.virtualDev = "e1000e"
ethernet0.connectionType = "custom"
ethernet0.vnet = "$($cfg.Net)"
ethernet0.addressType = "generated"
ide1:0.present = "TRUE"
ide1:0.fileName = "$($cfg.IsoPath)"
ide1:0.deviceType = "cdrom-image"
ide1:1.present = "TRUE"
ide1:1.fileName = "$($v.Boot)"
ide1:1.deviceType = "cdrom-image"
bios.bootOrder = "cdrom,hdd"
tools.syncTime = "FALSE"
floppy0.present = "FALSE"
"@
    Set-Content -LiteralPath $v.Vmx -Value $vmx -Encoding ASCII
    Log "Wrote $($v.Vmx)"
}

foreach ($v in $plan) {
    Log "Starting $($v.Name)"
    & $vmrun -T ws start $v.Vmx nogui 2>$null | Out-Null
    Start-Sleep 5
    if (-not (Test-VmRunning $v.Vmx)) {
        $vmLog = Join-Path $v.Dir 'vmware.log'
        $hint = if (Test-Path -LiteralPath $vmLog) { (@(Get-Content -LiteralPath $vmLog | Select-String -Pattern 'Msg_Post|msg\.|failed|Module|PowerOn' | Select-Object -Last 8) -join [Environment]::NewLine) } else { 'no vmware.log' }
        throw "$($v.Name) did not stay running after start. Check $vmLog. Last lines: $hint"
    }
}

$deadline = (Get-Date).AddMinutes(90)
foreach ($v in $plan) {
    Log "Waiting for $($v.Name) at $($v.IP) (port 445) and its setup"
    while ((Get-Date) -lt $deadline) {
        if (-not (Test-VmRunning $v.Vmx)) { throw "$($v.Name) powered off while waiting for setup. Look at its screen and $($v.Dir)\vmware.log." }
        if (Test-NetConnection $v.IP -Port 445 -InformationLevel Quiet -WarningAction SilentlyContinue) { break }
        Start-Sleep 30
    }
    $ready = $false
    while ((Get-Date) -lt $deadline) {
        & net.exe use "\\$($v.IP)\C`$" /user:Administrator $cfg.AdminPassword 2>$null | Out-Null
        if ($LASTEXITCODE -eq 0) {
            if (Test-Path "\\$($v.IP)\C`$\Lab\SetupDone.txt") { $ready = $true }
            & net.exe use "\\$($v.IP)\C`$" /delete 2>$null | Out-Null
            if ($ready) { break }
        }
        Start-Sleep 30
    }
    if (-not $ready) { throw "$($v.Name) did not finish its setup in 90 minutes. Look at the VM's screen." }
    Log "$($v.Name) finished its setup; waiting for its restart"
    Start-Sleep 90
    while ((Get-Date) -lt $deadline -and -not (Test-NetConnection $v.IP -Port 445 -InformationLevel Quiet -WarningAction SilentlyContinue)) { Start-Sleep 15 }
}

foreach ($v in $plan) {
    Log "Snapshotting $($v.Name) as 'Clean'"
    & $vmrun -T ws snapshot $v.Vmx Clean | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "vmrun snapshot failed for $($v.Name) (exit $LASTEXITCODE)." }
}
Log 'Lab build done: both machines are ready and snapshotted'
