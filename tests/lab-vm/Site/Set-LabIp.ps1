# Sets a static lab address on the active Windows NIC (no default gateway).
# Run as Administrator on the guest (scheduled task).
param([Parameter(Mandatory)][string]$IP, [int]$Prefix = 24, [string]$Dns = '127.0.0.1')
$log = 'C:\Lab\set-lab-ip.txt'
function Say($m) { $line = "$(Get-Date -Format o)  $m"; Add-Content -LiteralPath $log -Value $line; Write-Host $line }
try {
    $nic = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $_.InterfaceDescription -notlike '*Loopback*' -and $_.Name -notlike '*VMware Network Adapter*' } | Select-Object -First 1
    if (-not $nic) { throw 'No active lab NIC found' }
    Say "NIC=$($nic.Name) ifIndex=$($nic.ifIndex) setting $IP/$Prefix"
    Set-NetIPInterface -InterfaceIndex $nic.ifIndex -Dhcp Disabled -ErrorAction SilentlyContinue
    Get-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 1
    New-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress $IP -PrefixLength $Prefix | Out-Null
    Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses $Dns -ErrorAction SilentlyContinue
    try { Set-NetConnectionProfile -InterfaceIndex $nic.ifIndex -NetworkCategory Private -ErrorAction Stop } catch { Say "profile: $($_.Exception.Message)" }
    Start-Sleep -Seconds 1
    $addrs = Get-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 | Select-Object -ExpandProperty IPAddress
    $gw = Get-NetRoute -InterfaceIndex $nic.ifIndex -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue
    Say "IPv4=$($addrs -join ',') defaultGateway=$(if ($gw) { 'PRESENT' } else { 'none' })"
    Say 'DONE'
} catch { Say "ERROR: $_"; exit 1 }
