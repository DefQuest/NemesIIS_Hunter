# Deploys the elhawamdeya.com site source and helper scripts to WEB01 and runs
# Deploy-Site.ps1 through a scheduled task. Run from a normal host shell.
param([switch]$NoRun)
$ErrorActionPreference = 'Stop'
$build = Split-Path $PSScriptRoot -Parent
$cfg = Import-PowerShellDataFile (Join-Path $build 'Lab.config.psd1')
$web = $cfg.Machines.WEB01.IP
$pw = $cfg.AdminPassword
$here = $build
$siteSrc = Join-Path $PSScriptRoot 'elhawamdeya'

function Invoke-Net {
    param([string[]]$NetArgs, [switch]$IgnoreError)
    $prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    $out = @(& net.exe @NetArgs 2>&1 | Out-String); $code = $LASTEXITCODE
    $ErrorActionPreference = $prev
    if ($code -ne 0 -and -not $IgnoreError) { throw "net $($NetArgs -join ' ') failed ($code): $out" }
}
Invoke-Net @('use', "\\$web\C$", '/delete') -IgnoreError | Out-Null
Invoke-Net @('use', "\\$web\C$", $pw, '/user:Administrator') | Out-Null
try {
    $srcDst = "\\$web\C$\Lab\elhawamdeya-src"
    if (Test-Path -LiteralPath $srcDst) { Remove-Item -LiteralPath $srcDst -Recurse -Force }
    New-Item -ItemType Directory -Force -Path $srcDst | Out-Null
    Copy-Item -Path (Join-Path $siteSrc '*') -Destination $srcDst -Recurse -Force
    New-Item -ItemType Directory -Force -Path "\\$web\C$\Lab\godzilla" | Out-Null
    Copy-Item -LiteralPath (Join-Path $here 'Godzilla\VirtualPathProviderMemoryShell.cs') -Destination "\\$web\C$\Lab\godzilla\VirtualPathProviderMemoryShell.cs" -Force
    Copy-Item -LiteralPath (Join-Path $here 'Site\Deploy-Site.ps1') -Destination "\\$web\C$\Lab\Deploy-Site.ps1" -Force
    Copy-Item -LiteralPath (Join-Path $here 'Site\Patch-Site.ps1') -Destination "\\$web\C$\Lab\Patch-Site.ps1" -Force
    Copy-Item -LiteralPath (Join-Path $here 'Site\Set-LabIp.ps1') -Destination "\\$web\C$\Lab\Set-LabIp.ps1" -Force
    Set-Content -LiteralPath "\\$web\C$\Lab\lab-secrets.txt" -Value $pw -NoNewline
    if ($NoRun) { "Copied site and helper scripts to WEB01 ($web)" ; return }
    $log = "\\$web\C$\Lab\site-deploy.txt"
    Remove-Item -LiteralPath $log -Force -ErrorAction SilentlyContinue
    $prevEap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    & schtasks.exe /s $web /u Administrator /p $pw /create /tn DeployElHawamdeya /tr 'powershell -NoProfile -ExecutionPolicy Bypass -File C:\Lab\Deploy-Site.ps1' /sc once /st 00:00 /rl highest /f 2>&1 | Out-Null
    & schtasks.exe /s $web /u Administrator /p $pw /run /tn DeployElHawamdeya 2>&1 | Out-Null
    $ErrorActionPreference = $prevEap
    $done = $false
    for ($i = 0; $i -lt 60; $i++) {
        Start-Sleep -Seconds 2
        if (Test-Path -LiteralPath $log) {
            $t = Get-Content -LiteralPath $log -Raw -ErrorAction SilentlyContinue
            if ($t -match 'DONE' -or $t -match 'ERROR:') { $done = $true; break }
        }
    }
    if (Test-Path -LiteralPath $log) { Get-Content -LiteralPath $log } else { 'NO LOG PRODUCED' }
    & schtasks.exe /s $web /u Administrator /p $pw /delete /tn DeployElHawamdeya /f 2>&1 | Out-Null
    if (-not $done) { throw 'Deploy task did not finish with DONE/ERROR' }
} finally {
    Invoke-Net @('use', "\\$web\C$", '/delete') -IgnoreError | Out-Null
}
