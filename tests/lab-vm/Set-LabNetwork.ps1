# Moves the host-only VMnet1 adapter to the isolated 45.39.198.0/24 lab
# network. Run in an elevated PowerShell (UAC):
#   powershell -ExecutionPolicy Bypass -File G:\Vms\NemesIIs_Lab\Build\Set-LabNetwork.ps1
# No default gateway is created. No NAT/bridge is configured on VMnet1.
param([string]$IP = '45.39.198.1', [int]$Prefix = 24)
$ErrorActionPreference = 'Stop'
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { 'Run this in an administrator PowerShell.'; exit 1 }
$log = 'G:\Vms\NemesIIs_Lab\Logs\network-change.log'
function Say($m) { $line = "$(Get-Date -Format o)  $m"; Add-Content -LiteralPath $log -Value $line; Write-Host $line }
try {
    $alias = 'VMware Network Adapter VMnet1'
    $conflict = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceAlias -ne $alias -and $_.IPAddress -eq $IP }
    if ($conflict) { throw "Another adapter ($($conflict.InterfaceAlias)) already uses $IP" }
    Say "Setting $alias to $IP/$Prefix (host-only, no gateway)"
    Set-NetIPInterface -InterfaceAlias $alias -Dhcp Disabled -ErrorAction SilentlyContinue
    Get-NetIPAddress -InterfaceAlias $alias -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
    Get-NetRoute -InterfaceAlias $alias -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 1
    New-NetIPAddress -InterfaceAlias $alias -IPAddress $IP -PrefixLength $Prefix | Out-Null
    Set-DnsClientServerAddress -InterfaceAlias $alias -ResetServerAddresses -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
    try { Set-NetConnectionProfile -InterfaceAlias $alias -NetworkCategory Private -ErrorAction Stop } catch { Say "profile note: $($_.Exception.Message)" }
    $addrs = @(Get-NetIPAddress -InterfaceAlias $alias -AddressFamily IPv4 | ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)" }) -join ', '
    $gw = @(Get-NetRoute -InterfaceAlias $alias -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue)
    Say "OK: $alias IPv4=$addrs defaultGateway=$(if ($gw.Count) { 'PRESENT' } else { 'none' })"
    $prof = Get-NetConnectionProfile -InterfaceAlias $alias -ErrorAction SilentlyContinue
    if ($prof) { Say "NetworkCategory=$($prof.NetworkCategory)" }
    Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '45.39.198.0/24' -ErrorAction SilentlyContinue | ForEach-Object { Say "route $($_.DestinationPrefix) via $($_.InterfaceAlias) metric $($_.RouteMetric)" }
} catch {
    Say "ERROR: $_"
    exit 1
}
