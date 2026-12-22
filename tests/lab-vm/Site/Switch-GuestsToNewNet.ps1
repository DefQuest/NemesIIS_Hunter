# One-time: copies Set-LabIp.ps1 to WEB01 and FILE01 on the old 10.0.0.x
# addresses and runs it through scheduled tasks to move them to 45.39.198.5/.6.
# Run from a host shell before changing the host VMnet1 address.
$ErrorActionPreference = 'Continue'
$cfg = Import-PowerShellDataFile (Join-Path (Split-Path $PSScriptRoot -Parent) 'Lab.config.psd1')
$pw = $cfg.AdminPassword
$src = Join-Path (Split-Path $PSScriptRoot -Parent) 'Site\Set-LabIp.ps1'
$old = @{ WEB01 = '10.0.0.5'; FILE01 = '10.0.0.6' }
$new = @{ WEB01 = $cfg.Machines.WEB01.IP; FILE01 = $cfg.Machines.FILE01.IP }
foreach ($name in 'WEB01', 'FILE01') {
    $ip = $old[$name]
    $newIp = $new[$name]
    & net.exe use "\\$ip\C$" /delete 2>$null | Out-Null
    & net.exe use "\\$ip\C$" $pw /user:Administrator | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Cannot connect to $name at $ip" }
    try {
        Copy-Item -LiteralPath $src -Destination "\\$ip\C$\Lab\Set-LabIp.ps1" -Force
        Remove-Item -LiteralPath "\\$ip\C$\Lab\set-lab-ip.txt" -Force -ErrorAction SilentlyContinue
    } finally {
        & net.exe use "\\$ip\C$" /delete 2>$null | Out-Null
    }
    $tr = "powershell -NoProfile -ExecutionPolicy Bypass -File C:\Lab\Set-LabIp.ps1 -IP $newIp -Prefix $($cfg.LabPrefix)"
    $prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    & schtasks.exe /s $ip /u Administrator /p $pw /create /tn SetLabIp /tr $tr /sc once /st 00:00 /rl highest /f 2>&1 | Out-Null
    & schtasks.exe /s $ip /u Administrator /p $pw /run /tn SetLabIp 2>&1 | Out-Null
    $ErrorActionPreference = $prev
    "$name scheduled: $ip -> $newIp"
}
