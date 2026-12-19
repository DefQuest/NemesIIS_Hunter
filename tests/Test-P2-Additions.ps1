# P2 additions: XML fragment reader and Sigma-derived URI scoring. Windows PowerShell 5.1. The tool is NemesIIS_Hunter.ps1 next to or above this file.
$ErrorActionPreference = 'Stop'
$tool = Join-Path (Split-Path $PSScriptRoot) 'NemesIIS_Hunter.ps1'
if (-not (Test-Path -LiteralPath $tool)) { $tool = Join-Path $PSScriptRoot 'NemesIIS_Hunter.ps1' }
$root = Join-Path ([IO.Path]::GetTempPath()) ('nh_' + [guid]::NewGuid().ToString('N').Substring(0, 8))
$script:fail = 0
function Check($Name, $Got, $Want) { if ("$Got" -eq "$Want") { "  PASS  $Name" } else { $script:fail++; "  FAIL  $Name : got [$Got], want [$Want]" } }
function New-Case($n) { $d = Join-Path $root $n; [void][IO.Directory]::CreateDirectory($d); $d }

'P2 XML logs: read as a stream of fragments (rootless wevtutil output, declaration, cut-off files, DTD)'
$inv = [Globalization.CultureInfo]::InvariantCulture
$p2Ast = [Management.Automation.Language.Parser]::ParseFile($tool, [ref]$null, [ref]$null)
$warnings = New-Object 'Collections.Generic.List[string]'
function Show-Step { }
foreach ($f in $p2Ast.FindAll({ $args[0] -is [Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -in 'Read-EventXml', 'Get-EventFields', 'Add-Warning' }, $false)) { . ([scriptblock]::Create($f.Extent.Text)) }
function XEv2($rec, $chan, $id, $time) { "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>$id</EventID><TimeCreated SystemTime='$time'/><EventRecordID>$rec</EventRecordID><Channel>$chan</Channel></System><EventData><Data Name='A'>v$rec</Data><Data Name='B' /></EventData></Event>" }
$d = New-Case 'xmlfrag'
$evs = @((XEv2 1 'Security' 100 '2026-11-20T10:05:00.000Z'), (XEv2 2 'System' 100 '2026-11-20T10:06:00.000Z'), (XEv2 3 'Security' 300 '2026-11-20T10:07:00.000Z'), (XEv2 4 'Security' 200 '2026-11-20T10:10:00.000Z'), (XEv2 5 'Security' 100 '2026-11-20T10:40:00.000Z'))
$q2 = "*[System[Channel='Security' and (EventID=100 or EventID=200) and TimeCreated[@SystemTime>='2026-11-20T10:00:00.000Z' and @SystemTime<='2026-11-20T10:30:00.000Z']]]"
function RecIds($list) { (@($list | ForEach-Object { if ($_ -match '<EventRecordID>(\d+)<') { $Matches[1] } }) -join ',') }
$u8 = New-Object Text.UTF8Encoding($false)
$shapes = [ordered]@{
    'root <Events>'                  = '<Events>' + ($evs -join '') + '</Events>'
    'no root (wevtutil qe /f:xml)'   = ($evs -join "`r`n")
    'declaration plus root'          = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' + "`r`n<Events>" + ($evs -join '') + '</Events>'
    'declaration, no root'           = '<?xml version="1.0" encoding="UTF-8"?>' + "`r`n" + ($evs -join "`r`n")
}
foreach ($k in $shapes.Keys) {
    $x = "$d\$($k -replace '\W', '_').xml"; [IO.File]::WriteAllText($x, $shapes[$k], $u8)
    Check "XML [$k]: all five events" (RecIds @(Read-EventXml $x '*')) '1,2,3,4,5'
    Check "XML [$k]: channel, ID and time query" (RecIds @(Read-EventXml $x $q2)) '1,4'
    Check "XML [$k]: -One takes the first" (RecIds @(Read-EventXml $x $q2 -One)) '1'
    Check "XML [$k]: -Newest -One takes the last by time" (RecIds @(Read-EventXml $x $q2 -One -Newest)) '4'
    Check "XML [$k]: -Newest orders by time" (RecIds @(Read-EventXml $x '*' -Newest)) '5,4,3,2,1'
}
$u16 = "$d\utf16.xml"; [IO.File]::WriteAllText($u16, ($evs -join "`r`n"), [Text.Encoding]::Unicode)
Check 'XML in UTF-16 (a redirected wevtutil file) is read' (RecIds @(Read-EventXml $u16 '*')) '1,2,3,4,5'
$whole = '<Events>' + ($evs -join '') + '</Events>'
$cut = "$d\cut.xml"; [IO.File]::WriteAllText($cut, $whole.Substring(0, $whole.Length - 120), $u8)      # ends inside event 5
$warnings.Clear()
Check 'Cut-off XML keeps the events before the damage' (RecIds @(Read-EventXml $cut '*')) '1,2,3,4'
Check 'Cut-off XML: one warning naming the file and the count' ($warnings.Count -eq 1 -and $warnings[0] -match 'cut\.xml' -and $warnings[0] -match '4 event\(s\) were read') True
$null = @(Read-EventXml $cut $q2)
Check 'Cut-off XML read again with another query: still one warning' $warnings.Count 1
Check 'Cut-off XML: the filters still apply to the kept events' (RecIds @(Read-EventXml $cut $q2)) '1,4'
$dtd2 = "$d\dtd2.xml"
[IO.File]::WriteAllText($dtd2, '<?xml version="1.0"?><!DOCTYPE Events [<!ENTITY x "y">]>' + $whole, $u8)
$msg = ''; try { $null = @(Read-EventXml $dtd2 '*') } catch { $msg = $_.Exception.Message }
Check 'XML with a DTD is refused with a clear message' ($msg -match 'dtd2\.xml contains a DTD and was not read') True
$mid = "$d\dtdmid.xml"; [IO.File]::WriteAllText($mid, ($evs[0..1] -join '') + '<!DOCTYPE x [<!ENTITY y "z">]>' + ($evs[2..4] -join ''), $u8)
$warnings.Clear(); $got = @(Read-EventXml $mid '*')
Check 'DTD after some events: the events before it are kept, with a warning' "$(RecIds $got)|$($warnings.Count)" '1,2|1'
$bad = $false; try { $null = Get-EventFields '<!DOCTYPE E [<!ENTITY x "y">]><Event><EventData><Data Name="A">1</Data></EventData></Event>' } catch { $bad = $true }
Check 'event fields with a DTD are still refused' $bad True
$bad = $false; try { $null = Get-EventFields ('<Event><EventData><Data Name="A">' + ('x' * 8388608) + '</Data></EventData></Event>') } catch { $bad = $true }
Check 'event fields over 8 MB are still refused' $bad True
Check 'event fields read normally' (Get-EventFields "<Event><EventData><Data Name='A'>1</Data></EventData></Event>").A '1'
Check 'A missing file is still an error' $(try { $null = @(Read-EventXml "$d\nothere.xml" '*'); 'no error' } catch { 'error' }) 'error'

'P2 URI scoring: the 13 Sigma comparison cases (Attack >= 5, Suspicious 3-4, ignored < 3)'
foreach ($f in $p2Ast.FindAll({ $args[0] -is [Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -in 'ConvertFrom-PercentEncoding', 'Get-UriScore' }, $false)) { . ([scriptblock]::Create($f.Extent.Text)) }
foreach ($a in $p2Ast.FindAll({ $args[0] -is [Management.Automation.Language.AssignmentStatementAst] -and $args[0].Left.Extent.Text -cmatch '^\$re[A-Z]\w*$' }, $false)) { Invoke-Expression $a.Extent.Text }
function UriClass([string]$u) { $s = (Get-UriScore (ConvertFrom-PercentEncoding $u)).Score; $c = if ($s -ge 5) { 'Attack' } elseif ($s -ge 3) { 'Suspicious' } else { 'ignored' }; $c }
$padU = 'a' * 240
$uriCases = @(
    ,@('1 curly quote + line separator, short probe', '/app/%E2%80%9Ctest%E2%80%A8/login.aspx', 'Attack')
    ,@('2 full exploit shape', '/x/.../.../Windows/WinSxS/amd64_netfx4-aspnet_webadmin_b03f/default.aspx/%E2%80%9C%E2%80%A8Shared+Sub+New()', 'Attack')
    ,@('3 stock WinSxS landing page', '/x/Windows/WinSxS/amd64_netfx4-aspnet_webadmin_b03f/default.aspx', 'Attack')
    ,@('4 long URI + #Const + /../', "/$padU/../%23Const+X/$padU/page.aspx", 'Attack')
    ,@('5 #Const + #EndIf, short URI, no traversal', '/a/%23Const+X=1/%23EndIf/b.aspx', 'Suspicious')
    ,@('6 smart quotes only', '/search/%E2%80%9Chello%E2%80%9D', 'ignored')
    ,@('7 line separator only', '/p/%E2%80%A8x', 'Suspicious')
    ,@('8 NEL + curly quote', '/app/%E2%80%9Ct%C2%85/login.aspx', 'Attack')
    ,@('9 double-encoded separator + quote', '/app/%E2%80%9Cx%25E2%2580%25A8/login.aspx', 'Attack')
    ,@('10 plain /../ only', '/a/../b/default.aspx', 'ignored')
    ,@('11 /.../ only', '/a/.../b/default.aspx', 'Suspicious')
    ,@('12 =HttpContext. + long URI + %2e%2e', "/$padU/%2e%2e/=HttpContext.Current/$padU/x.aspx", 'Attack')
    ,@('13 fullwidth quote + U+2029', ('/z/' + [char]0xFF02 + 'a' + [char]0x2029 + '/p.aspx'), 'Attack')
)
foreach ($c in $uriCases) { Check "Sigma case $($c[0])" (UriClass $c[1]) $c[2] }
Check 'Traversal variants alone stay ignored' ((@('/a/../b', '/a/%2e%2e/b', '/a/..%5cb', '/a/..%20/b', '/a/..+/b') | ForEach-Object { UriClass $_ } | Select-Object -Unique) -join ',') 'ignored'
Check 'Traversal variants + long URI, no VB token: still ignored' (UriClass "/$padU/%2e%2e/$padU/x.aspx") 'ignored'
foreach ($tv in '/../', '/%2e%2e/', '/..%5c', '/..%20/', '/..+/') { Check "Traversal $tv + long URI + #Const counts" (UriClass "/$padU$tv%23Const+X/$padU/page.aspx") 'Attack' }
Check 'One directive alone (#Const) does not count' (UriClass '/a/%23Const+X=1/b.aspx') 'ignored'
Check 'Weak VB token alone does not count (Sub New in a search)' (UriClass '/search?q=Sub+New+York') 'ignored'
Check 'Smart-quoted "Sub New York" search stays ignored' (UriClass '/search/%E2%80%9CSub+New+York%E2%80%9D') 'ignored'
Check 'Weak VB token with a line separator counts' (UriClass '/a/%E2%80%A8Sub+New') 'Attack'
Check 'Double-encoded separator alone counts like a separator' (UriClass '/p/%25E2%2580%25A8x') 'Suspicious'
Check 'A decoded separator is counted once' ((Get-UriScore ('/p/' + [char]0x2028 + 'x')).Signs) 'unicode-line-break'


Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
if ($script:fail) { "`n$($script:fail) FAILED"; exit 1 } else { "`nAll checks passed" }
