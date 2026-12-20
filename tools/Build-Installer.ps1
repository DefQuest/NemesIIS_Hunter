# Rebuilds Install_NemesIIS_Hunter.ps1 from NemesIIS_Hunter.ps1: gzip + Base64 payload and SHA-256.
# Run after every change to NemesIIS_Hunter.ps1:
#   powershell -ExecutionPolicy Bypass -File .\tools\Build-Installer.ps1
# Keep this file pure ASCII.
[CmdletBinding()]
param(
    [string]$Script,
    [string]$Installer
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path | Split-Path -Parent
if (-not $Script)    { $Script    = Join-Path $root 'NemesIIS_Hunter.ps1' }
if (-not $Installer) { $Installer = Join-Path $root 'Install_NemesIIS_Hunter.ps1' }
if (-not (Test-Path -LiteralPath $Script))    { throw "Script not found: $Script" }
if (-not (Test-Path -LiteralPath $Installer)) { throw "Installer not found: $Installer" }

$raw = [IO.File]::ReadAllBytes($Script)
$sha = [Security.Cryptography.SHA256]::Create()
try { $hash = ([BitConverter]::ToString($sha.ComputeHash($raw)) -replace '-', '').ToUpper() } finally { $sha.Dispose() }

$ms = New-Object System.IO.MemoryStream
$gz = New-Object System.IO.Compression.GZipStream ($ms, [System.IO.Compression.CompressionMode]::Compress, $true)
try { $gz.Write($raw, 0, $raw.Length) } finally { $gz.Dispose() }
$b64 = [Convert]::ToBase64String($ms.ToArray())
$ms.Dispose()
$lines = [Collections.Generic.List[string]]::new()
for ($i = 0; $i -lt $b64.Length; $i += 76) { $lines.Add($b64.Substring($i, [Math]::Min(76, $b64.Length - $i))) }
$blob = [string]::Join("`r`n", $lines)

$scriptText = [IO.File]::ReadAllText($Script, [Text.Encoding]::UTF8)
$ver = [regex]::Match($scriptText, 'NemesIIS_Hunter v(\d+(?:\.\d+)*)').Groups[1].Value
if (-not $ver) { throw 'Could not read the version from NemesIIS_Hunter.ps1.' }

$text = [IO.File]::ReadAllText($Installer, [Text.Encoding]::ASCII)
if (-not [regex]::IsMatch($text, "\`$PayloadB64 = @'\r?\n.*?\r?\n'@", [Text.RegularExpressions.RegexOptions]::Singleline)) { throw 'Payload block not found in the installer.' }
$text = [regex]::Replace($text, "(\`$PayloadB64 = @'\r?\n).*?(\r?\n'@)", { param($m) $m.Groups[1].Value + $blob + $m.Groups[2].Value }, [Text.RegularExpressions.RegexOptions]::Singleline)
if (-not [regex]::IsMatch($text, "\`$ExpectedSHA256 = '[0-9A-F]{64}'")) { throw 'ExpectedSHA256 line not found in the installer.' }
$text = [regex]::Replace($text, "\`$ExpectedSHA256 = '[0-9A-F]{64}'", "`$ExpectedSHA256 = '$hash'")
$text = [regex]::Replace($text, 'Offline installer for NemesIIS Hunter v[\d.]+', "Offline installer for NemesIIS Hunter v$ver")
[IO.File]::WriteAllText($Installer, $text, [Text.Encoding]::ASCII)
"Wrote $Installer (v$ver, SHA-256 $hash, $($b64.Length) Base64 chars)."
