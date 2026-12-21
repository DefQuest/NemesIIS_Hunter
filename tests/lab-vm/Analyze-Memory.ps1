# First-pass analysis of the WEB01 memory image: find the lab-safe memory
# marker with the local strings tool, and write down the Volatility 3 step for
# when matching symbols are available. Run from a host shell:
#   powershell -ExecutionPolicy Bypass -File G:\Vms\NemesIIs_Lab\Build\Analyze-Memory.ps1
#   ... -WhatIf   prints the plan and changes nothing
# Nothing is downloaded, and no symbol table is fetched or built.
param([switch]$WhatIf)
$ErrorActionPreference = 'Stop'

$cfg = Import-PowerShellDataFile (Join-Path $PSScriptRoot 'Lab.config.psd1')
$lab = Split-Path $PSScriptRoot -Parent
$vmem = Join-Path $lab 'Evidence\WEB01\memory.vmem'
$results = Join-Path $lab 'Results\WEB01'
$scan = Join-Path $results 'memory-strings.txt'
$markerFile = Join-Path $results 'memory-marker.txt'
$guide = Join-Path $results 'volatility-steps.txt'
$log = Join-Path $lab 'Logs\memory-analysis.txt'
$strings = 'H:\winwows disk forewnsics tools\strings\strings64.exe'
$marker = 'NEMESIIS-MEMSHELL-LAB-2026-1115'

if (-not (Test-Path -LiteralPath $vmem)) { throw "Missing $vmem. Run Capture-Memory.ps1 first." }
if (-not (Test-Path -LiteralPath $strings)) { throw "Missing $strings." }
New-Item $results -ItemType Directory -Force | Out-Null
New-Item (Split-Path $log) -ItemType Directory -Force | Out-Null

function Say($m) {
    $line = "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')  $m"
    Write-Host $line
    if (-not $WhatIf) { Add-Content -LiteralPath $log -Value $line }
}

$hash = (Get-FileHash -LiteralPath $vmem -Algorithm SHA256).Hash
$version = (Get-Item -LiteralPath $strings).VersionInfo.FileVersion
if ($WhatIf) {
    "Image: $vmem (SHA256 $hash)"
    "Tool: $strings version $version"
    "Would scan for '$marker' and write $markerFile, $scan and $guide."
    return
}

Say "Image $vmem SHA256 $hash"
Say "strings64.exe version $version"

# Stream the strings to a file; a 4 GB image must not be held in memory.
$args = @('-n', '8', "`"$vmem`"")
$p = Start-Process -FilePath $strings -ArgumentList $args -NoNewWindow -Wait -PassThru -RedirectStandardOutput $scan
Say "strings finished (exit $($p.ExitCode)); output in $scan"

$hits = @(Select-String -LiteralPath $scan -SimpleMatch -Pattern $marker | Select-Object -First 50)
$report = @(
    "Memory marker scan - WEB01"
    "Image          : $vmem"
    "SHA256         : $hash"
    "Tool           : $strings version $version"
    "Marker         : $marker"
    "Marker hits    : $($hits.Count)"
    ""
) + @($hits | ForEach-Object { "line $($_.LineNumber): $($_.Line)" })
[IO.File]::WriteAllLines($markerFile, [string[]]$report)
Say "Marker hits: $($hits.Count) (details in $markerFile)"

# Volatility 3 is present only as an archive, and no Windows Server 2022
# symbol table exists in the tools folder. Record the command; do not run it
# and do not fetch a symbol pack.
$steps = @(
    "Volatility 3 follow-up (not executed in this lab)"
    ""
    "The in-memory class is a lab-safe mock: a harmless marker held by w3wp."
    "The strings scan above is the evidence available without symbols."
    "To go further, supply a Windows Server 2022 ISF symbol pack locally and run:"
    ""
    "  ~/projects/dfir-mcp-servers/.venv-vol3/bin/vol -f G:\Vms\NemesIIs_Lab\Evidence\WEB01\memory.vmem windows.pslist"
    "  ~/projects/dfir-mcp-servers/.venv-vol3/bin/vol -f G:\Vms\NemesIIs_Lab\Evidence\WEB01\memory.vmem windows.netscan"
    "  ~/projects/dfir-mcp-servers/.venv-vol3/bin/vol -f G:\Vms\NemesIIs_Lab\Evidence\WEB01\memory.vmem yarascan --yara-rule `"rule m { strings: `$a = '$marker' condition: `$a }`""
    ""
    "Limitations: no symbol table is installed, Volatility 3 is only a zip in"
    "the tools folder, and this script deliberately does not download one."
)
[IO.File]::WriteAllLines($guide, [string[]]$steps)
Say "Recorded the Volatility follow-up in $guide"
