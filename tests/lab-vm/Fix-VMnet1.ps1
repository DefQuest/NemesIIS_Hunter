# Puts the VMnet1 host adapter on 10.0.0.1/24. Run in an administrator PowerShell:
#   powershell -ExecutionPolicy Bypass -File G:\Vms\NemesIIs_Lab\Build\Fix-VMnet1.ps1
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { 'Run this in an administrator PowerShell.'; exit 1 }
$name = 'VMware Network Adapter VMnet1'
function Show { Get-NetIPAddress -InterfaceAlias $name -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object IPAddress, PrefixLength | Format-Table -AutoSize | Out-String | Write-Host }

'1. Restart the adapter'
Restart-NetAdapter -Name $name -Confirm:$false
Start-Sleep 5
Show

$ip = (Get-NetIPAddress -InterfaceAlias $name -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1).IPAddress
if (-not $ip -or $ip -like '169.254.*') {
    '2. Restart the VMware services'
    Restart-Service -Name 'VMware DHCP Service', 'VMware NAT Service' -Force
    Start-Sleep 5
    Show
    $ip = (Get-NetIPAddress -InterfaceAlias $name -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1).IPAddress
}
if (-not $ip -or $ip -like '169.254.*') {
    '3. Set the address by hand'
    $other = Get-NetIPAddress -IPAddress 10.0.0.1 -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceAlias -ne $name }
    if ($other) {
        "Another adapter already has 10.0.0.1: $($other.InterfaceAlias) ($((Get-NetAdapter -InterfaceIndex $other.InterfaceIndex).InterfaceDescription))."
        'Disable it or give it another address first, then run this script again.'
        exit 2
    }
    Set-NetIPInterface -InterfaceAlias $name -Dhcp Disabled
    Remove-NetIPAddress -InterfaceAlias $name -AddressFamily IPv4 -Confirm:$false -ErrorAction SilentlyContinue
    Remove-NetRoute -InterfaceAlias $name -AddressFamily IPv4 -Confirm:$false -ErrorAction SilentlyContinue
    New-NetIPAddress -InterfaceAlias $name -IPAddress 10.0.0.1 -PrefixLength 24 | Out-Null
    Show
}
$ip = (Get-NetIPAddress -InterfaceAlias $name -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1).IPAddress
if ($ip -eq '10.0.0.1') { 'DONE: VMnet1 is 10.0.0.1/24' } else { "NOT DONE: VMnet1 is $ip" }
