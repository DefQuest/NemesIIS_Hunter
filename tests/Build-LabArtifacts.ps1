# Builds made-up evidence from a scenario file (see tests/Scenarios/FullChain.psd1).
# Windows PowerShell 5.1.
#   .\Build-LabArtifacts.ps1 -Scenario .\tests\Scenarios\FullChain.psd1 -Out D:\lab
#   .\Build-LabArtifacts.ps1 -Scenario .\tests\Scenarios\FullChain.psd1 -Out D:\lab -ToolsPath 'H:\...\Eric suite net10'
# All commands in the scenario are only written as text. Nothing of them is started.
# The tool programs (MFTECmd, AmcacheParser) are started only when -ToolsPath is given.
param(
    [Parameter(Mandatory)][string]$Scenario,
    [Parameter(Mandatory)][string]$Out,
    [switch]$WithoutCompiled,
    [string]$ToolsPath,
    [datetime]$BaseDate = '2026-11-20'
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Lib\NemesIIS-Helpers.ps1')
$script:LabT0 = [datetime]::SpecifyKind([datetime]$BaseDate.ToString('yyyy-MM-dd'), 'Utc')
$s = Import-PowerShellDataFile -LiteralPath $Scenario
if ($s.Tail -ne $tail) { throw "The scenario Tail does not match `$tail in tests/Lib/NemesIIS-Helpers.ps1." }

$sys32 = 'C:\Windows\System32'; $w3 = "$sys32\inetsrv\w3wp.exe"; $sm = 'Microsoft-Windows-Sysmon/Operational'

# A time from the scenario: a clock time on the lab day, or a date and time.
function T([string]$t) {
    if ($t -match '^\d{4}-\d\d-\d\d') { [datetime]::SpecifyKind([datetime]::ParseExact($t, 'yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture), 'Utc') }
    else { At $t }
}
function HT($d) { $d.ToString('HH:mm:ss.fff') }
function IPOf($who) { if ($s.Attackers.ContainsKey($who)) { $s.Attackers[$who] } else { $who } }
# Turns the PowerShell part of a command into -enc text at build time. The
# plain text stays in the scenario; nothing encoded is stored in a file.
function ConvertTo-EncodedCommand([string]$Command) {
    if (-not $Command) { return $Command }
    $re = [regex]'(?is)(?<ps>powershell(?:\.exe)?)\s+(?:-(?:nop\w*|noni\w*|nol\w*|noe\w*|sta|mta)\s+)*(?:-(?:c|command)\s+)(?:"(?<q>(?:[^"]|"")*)"|(?<u>.+))$'
    $m = $re.Match($Command)
    if (-not $m.Success) { return $Command }
    $script = if ($m.Groups['q'].Success) { $m.Groups['q'].Value } else { $m.Groups['u'].Value }
    $b64 = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($script))
    $Command.Substring(0, $m.Index) + $m.Groups['ps'].Value + ' -NoProfile -enc ' + $b64
}

if (Test-Path -LiteralPath $Out) { Remove-Item -LiteralPath $Out -Recurse -Force }
$c = Join-Path $Out 'C'
[void][IO.Directory]::CreateDirectory($c)
$count = @{ Compiled = 0; Iis = 0; Events = 0; Files = 0 }

# ---------- compiled pages ----------
$compiledRel = 'Windows\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files\root\ab1\ef5'
[void][IO.Directory]::CreateDirectory((Join-Path $c $compiledRel))
$rowInfo = @{}; $rowNo = 0
foreach ($row in $s.Compiled) {
    $rowNo++
    $code = if ($row.Code -eq 'R') { Code 'R' $row.OutputFile } elseif ($row.Code -eq 'M') { Code 'M' $null } else { Code 'C' }
    # A row can carry a payload (for example the base64 of a memory-only mock)
    # that is written into the compiled page next to the fixed action code.
    if ($row.ContainsKey('Payload') -and $row.Payload) { $code = "$code${ls}Dim m=${lq}$($row.Payload)${rq}" }
    if (-not $WithoutCompiled) {
        Add-Compiled $Out (Join-Path $compiledRel ('default.aspx.{0:x8}.compiled' -f $rowNo)) $code $row.ID (T $row.Time)
        $count.Compiled++
    }
    $image = if ($row.Code -eq 'R') { "$sys32\cmd.exe" } elseif ($row.Command -match '^\s*certutil') { "$sys32\certutil.exe" } elseif ($row.Command -match '^\s*net\.exe') { "$sys32\net.exe" } else { "$sys32\cmd.exe" }
    $command = if ($row.Code -eq 'R') { "cmd /c type C:\Windows\Temp\$($row.OutputFile)" } else { ConvertTo-EncodedCommand $row.Command }
    $user = if ($row.Attacker -eq 'A') { 'NT AUTHORITY\SYSTEM' } else { 'IIS APPPOOL\DefaultAppPool' }
    $rowInfo[$row.ID] = [PSCustomObject]@{ No = $rowNo; PID = (1000 + $rowNo); Time = (T $row.Time); Image = $image; Command = $command; User = $user }
}

# ---------- IIS log and HTTP error log ----------
$reqs = New-Object System.Collections.ArrayList
function Add-Req($time, $method, $path, $status, $ip, $ua) { [void]$reqs.Add([PSCustomObject]@{ Time = $time; Method = $method; Path = $path; Status = $status; IP = $ip; UA = $ua; N = $reqs.Count }) }
$from = T $s.Benign.From; $to = T $s.Benign.To; $k = 0
for ($t = $from; $t -le $to; $t = $t.AddSeconds($s.Benign.StepSeconds)) {
    $q = $s.Benign.Requests[$k % $s.Benign.Requests.Count]
    Add-Req $t $q.Method $q.Path $q.Status $s.Others.BenignClients[$k % $s.Others.BenignClients.Count] $s.Benign.UserAgent
    $k++
}
foreach ($a in $s.OtherAttacks) { Add-Req (T $a.Time) $a.Method $a.Path $a.Status $a.IP $a.UserAgent }
foreach ($row in $s.Compiled) { Add-Req (T $row.Time) 'GET' "/'$($row.ID)$($s.Tail)" 200 (IPOf $row.Attacker) 'python' }
foreach ($row in $s.RequestsNoFile) { Add-Req (T $row.Time) 'GET' "/'$($row.ID)$($s.Tail)" $row.Status (IPOf $row.Attacker) 'python' }
$ordered = @($reqs | Sort-Object Time, N)

$logDir = Join-Path $c 'inetpub\logs\LogFiles\W3SVC1'
[void][IO.Directory]::CreateDirectory($logDir)
$day = $script:LabT0.ToString('yyyy-MM-dd')
$logLines = @(
    '#Software: Microsoft Internet Information Services 10.0'
    '#Version: 1.0'
    "#Date: $day 00:00:00"
    $hdr
)
foreach ($r in $ordered) {
    $logLines += "$($r.Time.ToString('yyyy-MM-dd HH:mm:ss')) $($s.Hosts.WEB01) $($r.Method) $($r.Path) - 80 - $($r.IP) $($r.UA) - $($r.Status) 0 0 15"
}
[IO.File]::WriteAllLines((Join-Path $logDir "u_ex$($script:LabT0.ToString('yyMMdd')).log"), [string[]]$logLines)
$count.Iis = $ordered.Count
if ($s.OldLogs) { & (Join-Path $PSScriptRoot 'Build-OldIisLogs.ps1') -OldLogs $s.OldLogs -OutFolder $logDir | Out-Null }

$errDir = Join-Path $c 'Windows\System32\LogFiles\HTTPERR'
[void][IO.Directory]::CreateDirectory($errDir)
$x = $s.Refused
[IO.File]::WriteAllLines((Join-Path $errDir 'httperr1.log'), [string[]]@(
        '#Software: Microsoft HTTP API 2.0'
        '#Version: 1.0'
        "#Date: $day 00:00:00"
        '#Fields: date time c-ip c-port s-ip s-port cs-version cs-method cs-uri sc-status s-siteid s-reason s-queuename'
        "$((T $x.Time).ToString('yyyy-MM-dd HH:mm:ss')) $(IPOf $x.Attacker) 49152 $($s.Hosts.WEB01) 80 HTTP/1.1 GET $($x.Path) $($x.Status) 1 $($x.Reason) -"
    ))

# ---------- event logs ----------
$script:rec = 0
$events = New-Object System.Collections.ArrayList
function Add-Event($channel, $id, $time, $xml, $text, $computer = 'WEB01') {
    $xml = $xml -replace '<Computer>WEB1</Computer>', "<Computer>$computer</Computer>"
    [void]$events.Add([PSCustomObject]@{ Channel = $channel; EventId = $id; Time = $time; Xml = $xml; Text = $text; RecordId = 0 })
}
$app = 'IIS APPPOOL\DefaultAppPool'; $sys = 'NT AUTHORITY\SYSTEM'

# One process start for every compiled row, and the Security twin 0.1 s later.
foreach ($row in $s.Compiled) {
    $ri = $rowInfo[$row.ID]
    $t = $ri.Time.AddSeconds(0.4)
    Add-Event $sm 1 $t (S1 (HT $t) $ri.PID $ri.Image $ri.Command $ri.User 1 $w3 'w3wp.exe -ap DefaultAppPool' $ri.User) $ri.Command
    $t = $t.AddSeconds(0.1)
    Add-Event 'Security' 4688 $t (Sec (HT $t) $ri.PID $ri.Image $ri.Command 1 $w3) $ri.Command
}

foreach ($e in $s.Events) {
    $t = T $e.Time; $ht = HT $t; $comp = if ($e.Computer) { $e.Computer } else { 'WEB01' }
    switch ($e.Kind) {
        'Process' {
            $ppid = if ($e.ParentRow) { $rowInfo[$e.ParentRow].PID } elseif ($e.PPID) { $e.PPID } else { 1 }
            $pimg = if ($e.ParentImage) { $e.ParentImage } elseif ($e.ParentRow) { $rowInfo[$e.ParentRow].Image } else { $w3 }
            $pcmd = if ($e.ParentCommandLine) { ConvertTo-EncodedCommand $e.ParentCommandLine } elseif ($e.ParentRow) { $rowInfo[$e.ParentRow].Command } else { 'w3wp.exe -ap DefaultAppPool' }
            $pu = if ($e.ParentUser) { $e.ParentUser } elseif ($e.ParentRow) { $rowInfo[$e.ParentRow].User } else { $sys }
            $cmdLine = ConvertTo-EncodedCommand $e.CommandLine
            Add-Event $sm 1 $t (S1 $ht $e.PID $e.Image $cmdLine $e.User $ppid $pimg $pcmd $pu) $cmdLine $comp
            if ($e.Sec) { $t2 = $t.AddSeconds(0.1); Add-Event 'Security' 4688 $t2 (Sec (HT $t2) $e.PID $e.Image $cmdLine $ppid $pimg) $cmdLine $comp }
        }
        'Network' { Add-Event $sm 3 $t (Ev $sm 3 $ht ([ordered]@{ Image = $e.Image; DestinationIp = $e.DestinationIp; DestinationPort = "$($e.DestinationPort)"; Protocol = $e.Protocol; User = $e.User })) "$($e.Image) $($e.DestinationIp):$($e.DestinationPort)" $comp }
        'FileCreate' { Add-Event $sm 11 $t (Ev $sm 11 $ht ([ordered]@{ Image = $e.Image; TargetFilename = $e.TargetFilename; User = $e.User; CreationUtcTime = $t.ToString('yyyy-MM-dd HH:mm:ss.fff') })) $e.TargetFilename $comp }
        'Logon' { Add-Event 'Security' 4624 $t (Ev 'Security' 4624 $ht ([ordered]@{ TargetUserName = ($e.TargetUser -split '\\')[-1]; TargetDomainName = ($e.TargetUser -split '\\')[0]; LogonType = "$($e.LogonType)"; IpAddress = $e.IpAddress; WorkstationName = $e.WorkstationName })) "Logon $($e.TargetUser) from $($e.IpAddress)" $comp }
        'Service' { Add-Event 'System' 7045 $t (Ev 'System' 7045 $ht ([ordered]@{ ServiceName = $e.ServiceName; ImagePath = $e.ImagePath; ServiceType = $e.ServiceType; StartType = $e.StartType; AccountName = $e.AccountName })) "$($e.ServiceName) $($e.ImagePath)" $comp }
        'LogClear' { Add-Event 'System' 104 $t (Ev 'System' 104 $ht ([ordered]@{ SubjectUserName = 'SYSTEM'; SubjectDomainName = 'NT AUTHORITY' })) 'The System log was cleared' $comp }
        'UserCreated' { Add-Event 'Security' 4720 $t (Ev 'Security' 4720 $ht ([ordered]@{ TargetUserName = $e.TargetUser; SubjectUserName = 'SYSTEM'; SubjectDomainName = 'NT AUTHORITY' })) "User $($e.TargetUser) created" $comp }
        'PasswordSet' { Add-Event 'Security' 4724 $t (Ev 'Security' 4724 $ht ([ordered]@{ TargetUserName = $e.TargetUser; SubjectUserName = 'SYSTEM'; SubjectDomainName = 'NT AUTHORITY' })) "Password of $($e.TargetUser) set" $comp }
        'GroupMember' { Add-Event 'Security' 4732 $t (Ev 'Security' 4732 $ht ([ordered]@{ TargetUserName = $e.Group; MemberName = $e.Member; SubjectUserName = 'SYSTEM'; SubjectDomainName = 'NT AUTHORITY' })) "$($e.Member) added to $($e.Group)" $comp }
        'Registry' { Add-Event $sm 13 $t (Ev $sm 13 $ht ([ordered]@{ Image = $e.Image; TargetObject = $e.TargetObject; Details = $e.Details; User = $e.User })) "$($e.TargetObject) $($e.Details)" $comp }
        'Bits' { Add-Event 'Microsoft-Windows-Bits-Client/Operational' 3 $t (Ev 'Microsoft-Windows-Bits-Client/Operational' 3 $ht ([ordered]@{ JobTitle = $e.JobTitle; JobId = $e.JobId; User = $e.User })) "BITS job $($e.JobTitle)" $comp }
        default { throw "Unknown event kind: $($e.Kind)" }
    }
}

# Ten ordinary events before the attack, in every log, so each log covers the day.
for ($i = 0; $i -lt 10; $i++) {
    $t = $script:LabT0.AddHours(8).AddMinutes($i)
    Add-Event 'Security' 4624 $t (Ev 'Security' 4624 (HT $t) ([ordered]@{ TargetUserName = 'operator'; TargetDomainName = 'CORP'; LogonType = '2'; IpAddress = '-'; WorkstationName = 'WEB01' })) 'Logon operator'
    Add-Event $sm 1 $t (S1 (HT $t) (700 + $i) "$sys32\explorer.exe" 'explorer.exe' 'CORP\operator' 600 "$sys32\services.exe" 'services.exe' $sys) 'explorer.exe'
    Add-Event 'System' 7036 $t (Ev 'System' 7036 (HT $t) ([ordered]@{ param1 = 'Windows Update'; param2 = 'running' })) 'Service state'
}

$logFiles = [ordered]@{ 'Security' = 'Security'; 'Sysmon' = $sm; 'System' = 'System'; 'Microsoft-Windows-Bits-Client%4Operational' = 'Microsoft-Windows-Bits-Client/Operational' }
$logFolder = Join-Path $c 'Windows\System32\winevt\Logs'
[void][IO.Directory]::CreateDirectory($logFolder)
foreach ($name in $logFiles.Keys) {
    $list = @($events | Where-Object { $_.Channel -eq $logFiles[$name] } | Sort-Object Time)
    $n = 0; $xml = foreach ($x in $list) { $n++; $x.RecordId = $n; $x.Xml -replace '<EventRecordID>\d+</EventRecordID>', "<EventRecordID>$n</EventRecordID>" }
    [IO.File]::WriteAllText((Join-Path $logFolder "$name.xml"), "<Events>$($xml -join '')</Events>")
    $count.Events += $list.Count
}

# ---------- IIS settings ----------
$cfgDir = Join-Path $c 'Windows\System32\inetsrv\config'
[void][IO.Directory]::CreateDirectory($cfgDir)
[IO.File]::WriteAllText((Join-Path $cfgDir 'applicationHost.config'), @'
<configuration>
  <system.applicationHost>
    <sites>
      <site name="Default Web Site" id="1">
        <application path="/" applicationPool="DefaultAppPool">
          <virtualDirectory path="/" physicalPath="C:\inetpub\wwwroot" />
        </application>
        <bindings><binding protocol="http" bindingInformation="*:80:" /></bindings>
        <logFile logFormat="W3C" directory="%SystemDrive%\inetpub\logs\LogFiles" enabled="true" />
      </site>
    </sites>
  </system.applicationHost>
</configuration>
'@)

# ---------- $MFT and $J ----------
$fs = New-Object FakeNtfs
$old = $script:LabT0.AddYears(-1)
$fs.Dir(5, 5, '.', $old); $fs.File(0, 1, $true, $false, 5, '$MFT', $old, $old)
$dirs = @{ 'C:' = 5 }; $nextDir = 10; $nextFile = 100; $fileEntry = @{}
function Ensure-Dir([string]$p) {
    $p = $p.TrimEnd('\')
    if ($dirs.ContainsKey($p)) { return $dirs[$p] }
    $i = $p.LastIndexOf('\')
    $parent = if ($i -gt 0) { $p.Substring(0, $i) } else { 'C:' }
    $pe = Ensure-Dir $parent
    $e = $script:nextDir; $script:nextDir++
    $fs.Dir($e, $pe, (Split-Path $p -Leaf), $old)
    $dirs[$p] = $e
    return $e
}
foreach ($f in $s.Files) {
    $t = T $f.Time
    $dir = Ensure-Dir (Split-Path $f.Path -Parent)
    $name = Split-Path $f.Path -Leaf
    if (-not $fileEntry.ContainsKey($f.Path)) { $fileEntry[$f.Path] = $script:nextFile; $script:nextFile++ }
    $e = $fileEntry[$f.Path]
    if ($f.Action -eq 'Delete') { $fs.Delete($t, $e, 1, $dir, $name) } else { $fs.New($t, $e, 1, $dir, $name) }
    $count.Files++
}
$fs.Save($c)

if ($ToolsPath) {
    $mfte = @(Get-ChildItem -LiteralPath $ToolsPath -Recurse -File -Filter 'MFTECmd.exe' -ErrorAction SilentlyContinue | Select-Object -First 1)[0]
    if (-not $mfte) { throw "MFTECmd.exe was not found in $ToolsPath" }
    [void][IO.Directory]::CreateDirectory((Join-Path $c 'csv'))
    & $mfte.FullName -f (Join-Path $c '$MFT') --csv (Join-Path $c 'csv') --csvf '1_$MFT_Output.csv' | Out-Null
    & $mfte.FullName -f (Join-Path $c '$Extend\$J') --csv (Join-Path $c 'csv') --csvf '2_$J_Output.csv' | Out-Null
} else { $fs.SaveCsv((Join-Path $c 'csv')) }

# ---------- Amcache ----------
# The hive itself cannot be made here: RegLoadAppKey needs an existing hive file,
# and Windows refuses to save one without a privilege that this session has not.
# This CSV has the shape AmcacheParser writes, so the tool reads it the same way.
$amcDir = Join-Path $c 'amc'
[void][IO.Directory]::CreateDirectory($amcDir)
$amcRows = foreach ($a in $s.Amcache) { "lab,0006,$((T $a.Time).ToString('yyyy-MM-dd HH:mm:ss')),$($a.SHA1),False,$($a.Path),$(Split-Path $a.Path -Leaf),8" }
[IO.File]::WriteAllLines((Join-Path $amcDir '1_Amcache_UnassociatedFileEntries.csv'), [string[]](@('ApplicationName,ProgramId,FileKeyLastWriteTimestamp,SHA1,IsOsComponent,FullPath,Name,Size') + @($amcRows)))
[void][IO.Directory]::CreateDirectory((Join-Path $c 'Windows\AppCompat\Programs'))

# ---------- Hayabusa results ----------
$all = @($events)
$alerts = foreach ($a in $s.Alerts) {
    $hit = @($all | Where-Object { $_.Channel -eq $a.Channel -and $_.Text -like "*$($a.Match)*" })[0]
    if (-not $hit) { $at = T $a.Time; $hit = @($all | Where-Object { $_.Channel -eq $a.Channel -and $_.EventId -eq $a.EventID } | Sort-Object { [math]::Abs(($_.Time - $at).TotalSeconds) })[0] }
    [ordered]@{
        Timestamp = (T $a.Time).ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
        RuleTitle = $a.RuleTitle
        Level     = $a.Level
        Computer  = $a.Computer
        Channel   = $a.Channel
        EventID   = $a.EventID
        RecordID  = $(if ($hit) { $hit.RecordId } else { 1 })
        MitreTags = $a.MitreTags
        Details   = [ordered]@{ Cmdline = $a.Match }
    }
}
[IO.File]::WriteAllText((Join-Path $Out 'Hayabusa.json'), ((J @($alerts) -Pretty) -join "`r`n"))

# ---------- the truth ----------
[IO.File]::WriteAllText((Join-Path $Out 'TRUTH.txt'), ($s.Truth | ConvertTo-Json -Depth 5))

"Compiled files : $($count.Compiled)"
"IIS log lines  : $($count.Iis)"
"Event log rows : $($count.Events)"
"File system    : $($count.Files) entries"
"Written to     : $Out"
