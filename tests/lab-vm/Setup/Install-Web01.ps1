# First logon on WEB01, as administrator. Runs from the boot ISO: <drive>:\Setup\
# It only makes the victim machine of the lab ready. Nothing here is hidden.
$ErrorActionPreference = 'Stop'
if (Test-Path 'C:\Lab\SetupDone.txt') { 'Already set up'; exit 0 }
$cfg = Import-PowerShellDataFile (Join-Path $PSScriptRoot 'Lab.config.psd1')
$m = $cfg.Machines.WEB01

Set-TimeZone -Id 'UTC'
Rename-Computer -NewName 'WEB01' -Force
$nic = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $_.InterfaceDescription -notlike '*Loopback*' } | Select-Object -First 1
New-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress $m.IP -PrefixLength 24 | Out-Null
Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses 127.0.0.1
try { Set-NetConnectionProfile -InterfaceIndex $nic.ifIndex -NetworkCategory Private } catch { }
Enable-NetFirewallRule -DisplayGroup 'File and Printer Sharing'
Enable-NetFirewallRule -DisplayGroup 'Remote Service Management'

Install-WindowsFeature Web-Server, Web-Asp-Net45, Web-Mgmt-Tools | Out-Null
New-Item 'C:\Lab' -ItemType Directory -Force | Out-Null
Copy-Item (Join-Path $PSScriptRoot 'Lab.aspx') 'C:\inetpub\wwwroot\Lab.aspx' -Force
& "$env:SystemRoot\System32\inetsrv\appcmd.exe" set apppool "DefaultAppPool" /processModel.identityType:LocalSystem | Out-Null

# Process starts in the event log, with the command line.
auditpol /set /subcategory:"Process Creation" /success:enable | Out-Null
$key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
New-Item $key -Force | Out-Null
New-ItemProperty $key -Name ProcessCreationIncludeCmdLine_Enabled -Value 1 -PropertyType DWord -Force | Out-Null

Copy-Item (Join-Path $PSScriptRoot 'Sysmon64.exe') 'C:\Lab\Sysmon64.exe' -Force
Copy-Item (Join-Path $PSScriptRoot 'Sysmon-Lab.xml') 'C:\Lab\Sysmon-Lab.xml' -Force
& 'C:\Lab\Sysmon64.exe' -accepteula -i 'C:\Lab\Sysmon-Lab.xml' | Out-Null

# Only the FILE01 password; the boot ISO is not kept.
Set-Content -LiteralPath 'C:\Lab\lab-secrets.txt' -Value $cfg.FileAdminPassword -NoNewline
Set-Content -LiteralPath 'C:\Lab\SetupDone.txt' -Value "WEB01 $(Get-Date -Format o)"
Restart-Computer -Force
