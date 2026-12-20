# Makes docs\banner.svg from the banner rows in NemesIIS_Hunter.ps1 (Show-NemesIISBanner).
# Run again after you change the banner:  powershell -ExecutionPolicy Bypass -File .\tools\New-BannerSvg.ps1
# Keep this file pure ASCII: box characters are written as [char] codes.
[CmdletBinding()]
param(
    [string]$Script,
    [string]$Out
)
$ErrorActionPreference = 'Stop'
# $PSScriptRoot was empty in a param default here, so the folder is found in the body.
$root = Split-Path -Parent $MyInvocation.MyCommand.Path | Split-Path -Parent
if (-not $Script) { $Script = Join-Path $root 'NemesIIS_Hunter.ps1' }
if (-not $Out)    { $Out    = Join-Path $root 'docs\banner.svg' }
$inv = [Globalization.CultureInfo]::InvariantCulture
function N([double]$v) { [Math]::Round($v, 2).ToString('0.##', $inv) }

# --- 1. Take the rows out of the script (never a copy, so the picture cannot drift)
$text   = [IO.File]::ReadAllText($Script, [Text.Encoding]::UTF8)
$rows   = @([regex]::Matches($text, '\$\{y\}(.{66})\$\{c\}') | ForEach-Object { $_.Groups[1].Value })
$subRow = @([regex]::Matches($text, '\$\{r\}(.{66})\$\{c\}') | ForEach-Object { $_.Groups[1].Value } | Where-Object { $_ -match 'H U N T E R' })
if ($rows.Count -ne 6)   { throw "Expected 6 letter rows in Show-NemesIISBanner, found $($rows.Count)." }
if ($subRow.Count -ne 1) { throw "Expected 1 subtitle row, found $($subRow.Count)." }
$subtitle = $subRow[0].Trim()
$ver = [regex]::Match($subtitle, 'v[\d.]+').Value; if (-not $ver) { $ver = 'v4.1' }

# --- 2. Grid: one character = one cell. 68 columns x 12 rows (box included)
$cw = 10; $ch = 20; $m = 24; $cols = 68; $nrows = 12
$boxW = $cols * $cw; $boxH = $nrows * $ch
$W = $boxW + 2 * $m; $H = $boxH + 2 * $m

$full = [string][char]0x2588
$sh   = @{ ([string][char]0x2557) = 'TR'; ([string][char]0x2554) = 'TL'; ([string][char]0x255D) = 'BR'; ([string][char]0x255A) = 'BL'
           ([string][char]0x2550) = 'H';  ([string][char]0x2551) = 'V' }
$a = 1 / 3; $b = 2 / 3

$cells = New-Object Text.StringBuilder     # solid letter cells, one rectangle per run
$lines = New-Object Text.StringBuilder     # shadow lines, one path
for ($r = 0; $r -lt 6; $r++) {
    $row = $rows[$r]
    $y = $m + (2 + $r) * $ch
    $i = 0
    while ($i -lt 66) {
        $c = [string]$row[$i]
        $x = $m + (1 + $i) * $cw
        if ($c -eq $full) {
            $j = $i; while ($j -lt 66 -and [string]$row[$j] -eq $full) { $j++ }
            [void]$cells.Append("<rect x=`"$(N $x)`" y=`"$(N $y)`" width=`"$(N (($j - $i) * $cw))`" height=`"$ch`"/>")
            $i = $j; continue
        }
        if ($c -ne ' ') {
            if (-not $sh.ContainsKey($c)) { throw "Unknown character U+$('{0:X4}' -f [int][char]$c) in row $($r + 1), column $($i + 1)." }
            $p = {
                param($pts)
                $o = for ($k = 0; $k -lt $pts.Count; $k += 2) { "$(if ($k) { 'L' } else { 'M' })$(N ($x + $pts[$k] * $cw)) $(N ($y + $pts[$k + 1] * $ch))" }
                [void]$lines.Append(($o -join '') )
            }
            switch ($sh[$c]) {
                'H'  { & $p @(0, $a, 1, $a); & $p @(0, $b, 1, $b) }
                'V'  { & $p @($a, 0, $a, 1); & $p @($b, 0, $b, 1) }
                'TL' { & $p @($a, 1, $a, $a, 1, $a); & $p @($b, 1, $b, $b, 1, $b) }
                'TR' { & $p @(0, $a, $b, $a, $b, 1); & $p @(0, $b, $a, $b, $a, 1) }
                'BL' { & $p @($a, 0, $a, $b, 1, $b); & $p @($b, 0, $b, $a, 1, $a) }
                'BR' { & $p @($b, 0, $b, $b, 0, $b); & $p @($a, 0, $a, $a, 0, $a) }
            }
        }
        $i++
    }
}

# --- 3. Border: a double line, like the terminal
$bx = $m; $by = $m
$o1 = "x=`"$(N ($bx + $cw * $a))`" y=`"$(N ($by + $ch * $a))`" width=`"$(N ($boxW - 2 * $cw * $a))`" height=`"$(N ($boxH - 2 * $ch * $a))`""
$o2 = "x=`"$(N ($bx + $cw * $b))`" y=`"$(N ($by + $ch * $b))`" width=`"$(N ($boxW - 2 * $cw * $b))`" height=`"$(N ($boxH - 2 * $ch * $b))`""

# --- 4. Subtitle: one line of text, fixed width so no font can change it
$subW = $subtitle.Length * $cw
$subX = $m + $boxW / 2
$subY = $m + 9 * $ch + 14
$subtitleXml = [Net.WebUtility]::HtmlEncode($subtitle).Replace([string][char]0x2022, '&#8226;')

$svg = @"
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 $W $H" width="$W" height="$H" role="img" aria-labelledby="t d"><title id="t">NemesIIS Hunter</title><desc id="d">Banner: NEMESIIS in large yellow block letters inside a cyan double-line box. Below it: HUNTER, CVE-2026-142748 and $ver.</desc>
<rect width="$W" height="$H" rx="10" fill="#012456"/>
<rect $o1 fill="none" stroke="#3bd6f5" stroke-width="1.5"/>
<rect $o2 fill="none" stroke="#3bd6f5" stroke-width="1.5"/>
<g fill="#ffe14d" shape-rendering="crispEdges">$($cells.ToString())</g>
<path d="$($lines.ToString())" fill="none" stroke="#b8a22e" stroke-width="1.5"/>
<text x="$(N $subX)" y="$(N $subY)" text-anchor="middle" textLength="$subW" lengthAdjust="spacingAndGlyphs" font-family="Consolas,'Courier New',monospace" font-size="16" fill="#e6edf3" xml:space="preserve">$subtitleXml</text>
</svg>
"@
$svg = ($svg -replace "`r`n", "`n").TrimEnd() + "`n"
if ($svg -match '[^\x00-\x7F]') { throw 'The picture would contain non-ASCII characters.' }
[IO.File]::WriteAllText($Out, $svg, (New-Object Text.UTF8Encoding($false)))
"Wrote $Out (6 rows checked)"
