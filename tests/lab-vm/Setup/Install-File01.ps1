# First logon on FILE01, as administrator. Runs from the boot ISO: <drive>:\Setup\
# It only makes the victim machine of the lab ready. Nothing here is hidden.
$ErrorActionPreference = 'Stop'
if (Test-Path 'C:\Lab\SetupDone.txt') { 'Already set up'; exit 0 }
$cfg = Import-PowerShellDataFile (Join-Path $PSScriptRoot 'Lab.config.psd1')
$m = $cfg.Machines.FILE01
New-Item 'C:\Lab' -ItemType Directory -Force | Out-Null
try { Start-Transcript -Path 'C:\Lab\setup-log.txt' -Append | Out-Null } catch { }

Set-TimeZone -Id 'UTC'
if ($env:COMPUTERNAME -ne 'FILE01') { try { Rename-Computer -NewName 'FILE01' -Force } catch { Write-Warning "Rename-Computer: $_" } }
$nic = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $_.InterfaceDescription -notlike '*Loopback*' } | Select-Object -First 1
if (-not (Get-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -IPAddress $m.IP -ErrorAction SilentlyContinue)) {
    New-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress $m.IP -PrefixLength 24 | Out-Null
}
Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses 127.0.0.1
try { Set-NetConnectionProfile -InterfaceIndex $nic.ifIndex -NetworkCategory Private } catch { }
Enable-NetFirewallRule -DisplayGroup 'File and Printer Sharing' -ErrorAction SilentlyContinue

Install-WindowsFeature FS-FileServer | Out-Null
New-Item 'C:\Shares\Finance' -ItemType Directory -Force | Out-Null
1..5 | ForEach-Object { Set-Content -LiteralPath "C:\Shares\Finance\finance$_.txt" -Value "Made-up finance file $_" }
if (-not (Get-SmbShare -Name 'Finance' -ErrorAction SilentlyContinue)) {
    New-SmbShare -Name 'Finance' -Path 'C:\Shares\Finance' -ReadAccess 'Everyone' | Out-Null
}

if (-not (Get-LocalUser -Name 'lab_admin' -ErrorAction SilentlyContinue)) {
    $pw = ConvertTo-SecureString $cfg.FileAdminPassword -AsPlainText -Force
    New-LocalUser -Name 'lab_admin' -Password $pw -PasswordNeverExpires -AccountNeverExpires | Out-Null
}
$inAdmins = @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue | Where-Object { $_.Name -like '*\lab_admin' }).Count -gt 0
if (-not $inAdmins) { Add-LocalGroupMember -Group 'Administrators' -Member "$env:COMPUTERNAME\lab_admin" | Out-Null }
Enable-NetFirewallRule -DisplayGroup 'Remote Service Management' -ErrorAction SilentlyContinue

auditpol /set /subcategory:"Process Creation" /success:enable | Out-Null
$key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
New-Item $key -Force | Out-Null
New-ItemProperty $key -Name ProcessCreationIncludeCmdLine_Enabled -Value 1 -PropertyType DWord -Force | Out-Null

Copy-Item (Join-Path $PSScriptRoot 'Sysmon64.exe') 'C:\Lab\Sysmon64.exe' -Force
Copy-Item (Join-Path $PSScriptRoot 'Sysmon-Lab.xml') 'C:\Lab\Sysmon-Lab.xml' -Force
if (-not (Get-Service -Name 'Sysmon64', 'Sysmon' -ErrorAction SilentlyContinue)) {
    # Sysmon writes progress to stderr; do not let PS 5.1 turn that into a stop.
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    & 'C:\Lab\Sysmon64.exe' -accepteula -i 'C:\Lab\Sysmon-Lab.xml' *> 'C:\Lab\sysmon-install.txt'
    $ErrorActionPreference = $prev
}

Set-Content -LiteralPath 'C:\Lab\SetupDone.txt' -Value "FILE01 $(Get-Date -Format o)"
try { Stop-Transcript | Out-Null } catch { }
Restart-Computer -Force
