<#
.SYNOPSIS
    NemesIIS_Hunter v4.0 - links ASP.NET .compiled files to IIS requests for CVE-2026-142748.

.DESCRIPTION
    Starts from the .compiled files, then adds IIS data and, if wanted, Windows event logs.
    The tool only reads evidence.

    Match column:
      Exact      The request ID from the URL is inside the .compiled file.
      Probable   No ID available. Only one request and one file fit the time window.
      Ambiguous  No ID available. Several candidates fit; the closest unused one is shown.
      None       No request fits.
      Repeat     The same request was sent again after its page was compiled, so the page ran again.

    Several attackers are kept apart by IP. Each IP has its own time window, from its first to its last
    attack request. Windows of IPs that only tried and failed are not searched.
      AttackerIPs, IPCount  The IP behind the row. If several fit equally well, all are listed and counted.
      IPBasis               Why. Strongest first: the request itself, reading the command's output file,
                            being the only IP that fits the time, the IP named in the event. "Time window
                            only" is weak: nothing but the time ties the event to that IP.
      Attackers file        One row per IP: how far it got, and which other IPs behave alike (never merged).
      By_IP folder          A timeline per IP, if more than one IP is in the Timeline.

    MITRE ATT&CK: the MITRE column in the Timeline has every technique of the row with its state in brackets,
    for example "T1105 Ingress Tool Transfer [Confirmed, failed]". MITRE_Techniques has the proof.
      Confirmed                 The command, event or file itself shows the technique.
      Likely                    It fits, but needs an interpretation. The Why column says which.
      Not tied to the attacker  Seen, but only the time ties it to the IP.
      Hint                      Only the tag of a Hayabusa rule says so. Not counted.
      Not mapped                Commands no rule fits, listed so that nothing is missed in silence.
    The Result column says if it worked. "No new file seen" = $J shows that the download left no file.

    With $MFT and $J, files named in the logs are followed from creation to deletion, also if renamed
    (Source = FILE in the Timeline, and the File_History file). New programs and scripts in any folder are
    listed too, even if no log names them. $MFT and $J do not say who did it: the IP
    comes from a command or request that names the file close in time.
    Nothing is left out because of its name alone, as attackers copy the names of Windows programs. Path, parent
    process and command line must fit too. Files left out of the Timeline stay in File_History with the reason
    in the Note column. Files of Windows Update are known by their second name in WinSxS, and are only counted.

    FileSHA1 is the SHA1 of the program in the Process column, or of the file in a FILE row. FileSHA1Source says
    where it comes from: Sysmon, or else Amcache. A hash of another version of the file is not used. The tool
    cannot hash the files itself, as a collection normally does not have them. "Not recorded" = no log has it.
    One person can use several IPs, and one IP can hide several people.

    The Timeline file holds web requests (Source = WEB) and, if event logs were searched, what the
    attacker did on the server (Source = HOST), one row per action. Repeats and background events
    are left out of it, but stay in the Host_Events file.
      - It starts at the first attack request (5 seconds earlier, as IIS can log a request just after
        its command starts). Earlier events are counted in Summary.txt.
      - After the last request it keeps activity that came from the web server, and serious findings.
      - Step ties together a command request, what it ran, and the request that read its output.
        Rows are in step order, so a request can sit just above a command with a time 1-2 seconds earlier.
      - Output files are matched by name. A command is matched to its request by time, as IIS does not log it.
      - Alerts holds the Hayabusa rules (medium and above) that fired on that event or on one it caused.

    All times are UTC. In the Payload column, " | " marks a line break in the injected code.
    A CSV value starting with = + - or @ gets a leading ' so a spreadsheet will not run it.

    The script never asks questions. Started without arguments it shows its help and stops. Once it has
    -Path or any other argument, what is not given is looked for, and it prints what it uses.

.PARAMETER Path
    The folder with the collected files, for example the one that holds C\Windows and C\inetpub.
    If left out, the current folder, the script's folder and the Desktop are searched, in that order.
    To check the computer the script runs on, give -Path C:\

.PARAMETER EventScan
    Aggressive is the default. None skips the event logs.
    Lightweight  Security 4688 and Sysmon 1, 3, 11, from 2 minutes before to 10 minutes after the attack.
    Aggressive   Every event log in the folder, from 1 hour before to 6 hours after.
    Both look for children of w3wp.exe, known output files, the attacker IP and cleared logs.

.PARAMETER HayabusaPath
    If left out, a Hayabusa program next to the script, on the Desktop or in PATH is used. "none" skips it.
    The Hayabusa program (2.x or later), its folder, or results it already made: CSV, JSON or
    JSONL, any profile and time format. The HTML report is only a summary and cannot be used.
    Needs -EventLogPath. Alerts are matched to events by computer, event ID and record number, or for
    process starts that could not be read, by computer, process ID, program name and time (2 seconds).

.PARAMETER FileSystemPath
    If left out, $MFT and $Extend\$J of the same collection are used. "none" skips them.
    The folder that holds $MFT and $Extend\$J, or a folder with the CSV files MFTECmd made from them.

.PARAMETER AmcachePath
    If left out, Windows\AppCompat\Programs\Amcache.hve of the same collection is used. "none" skips it.
    Amcache.hve, its folder, or a folder with the CSV files AmcacheParser made from it. It gives the SHA1 of
    programs when Sysmon did not log it.

.PARAMETER NoIisLogs
    Do not read the IIS logs. Then there are no IP addresses. The same as -IisLogPath none.

.PARAMETER NoEventLogs
    Do not read the event logs, so Hayabusa does not run either. The same as -EventScan None.

.PARAMETER NoSysmon
    Read the event logs, but not the Sysmon log. Hayabusa alerts on Sysmon events are left out too.

.PARAMETER NoHayabusa
    Do not run or read Hayabusa. The same as -HayabusaPath none.

.PARAMETER NoMft
    No file history from $MFT and $J. The same as -FileSystemPath none.

.PARAMETER HttpErrPath
    The HTTP.sys error logs (HTTPERR): a folder, or one httperr*.log file. If left out,
    Windows\System32\LogFiles\HTTPERR of the same collection is used. "none" skips it.
    These are requests HTTP.sys refused before ASP.NET ran. They are never matched to a page.

.PARAMETER NoAmcache
    No SHA1 from Amcache. The same as -AmcachePath none.

.PARAMETER NoHttpErr
    No HTTP.sys error logs. The same as -HttpErrPath none.

.PARAMETER ToolsPath
    A folder with the tools (MFTECmd.exe, AmcacheParser.exe, Hayabusa), searched with its subfolders. If left
    out, they are looked for next to the script, on the Desktop and in PATH: the two .exe files up to 3 folders
    deep, Hayabusa directly there or in a folder whose name starts with "hayabusa".

.PARAMETER FileTimeOffsetHours
    Hours to ADD to file times to reach UTC. If left out, it is measured from the exact
    matches (3 or more needed), otherwise 0.

.PARAMETER Quiet
    Shows nothing while it works, only the summary at the end. Errors that stop the script are still shown.
    The messages are saved as Run_Log.txt in the results folder, with the time in UTC.

.PARAMETER Help
    Shows a short help with all arguments and stops. So does the script without any argument.

.EXAMPLE
    .\NemesIIS_Hunter.ps1 -Path .
    Looks for everything in the current folder.

.EXAMPLE
    .\NemesIIS_Hunter.ps1 -Path D:\case\Artifacts -HayabusaPath D:\tools\hayabusa

.EXAMPLE
    .\NemesIIS_Hunter.ps1 -CompiledPath D:\case\TempAspNet -IisLogPath D:\case\LogFiles -EventLogPath D:\case\winevt\Logs
#>
[CmdletBinding()]
param(
    [string]$Path,
    [string]$CompiledPath,
    [string]$IisLogPath,
    [string]$OutputDir,
    [string]$Format,
    [string]$EventLogPath,
    [string]$EventScan,
    [string]$HayabusaPath,
    [string]$FileSystemPath,
    [string]$AmcachePath,
    [string]$HttpErrPath,
    [string]$ToolsPath,
    [double]$FileTimeOffsetHours,
    [ValidateRange(0, 3600)][int]$MaxGapSeconds = 5,
    [switch]$Quiet,
    [switch]$NoIisLogs, [switch]$NoEventLogs, [switch]$NoSysmon, [switch]$NoHayabusa, [switch]$NoMft, [switch]$NoAmcache, [switch]$NoHttpErr,
    [Alias('h')][switch]$Help
)

# Keep this file UTF-8 with BOM: the banner uses box characters, and PowerShell 5.1 misreads them without a BOM.
$ErrorActionPreference = 'Stop'
$inv      = [Globalization.CultureInfo]::InvariantCulture
$warnings = New-Object 'Collections.Generic.List[string]'
$notes    = New-Object 'Collections.Generic.List[string]'      # good to know, nothing to fix

# Progress messages. With -Quiet they go to Run_Log.txt instead of the screen.
$runLog = New-Object 'Collections.Generic.List[string]'
function Show-Step([string]$Text, [ConsoleColor]$ForegroundColor = 'Gray') {
    $runLog.Add("$([datetime]::UtcNow.ToString('yyyy-MM-dd HH:mm:ss', $inv))  $($Text.Trim())")
    if ($Quiet) { return }
    if ($PSBoundParameters.ContainsKey('ForegroundColor')) { Write-Host $Text -ForegroundColor $ForegroundColor } else { Write-Host $Text }
}

function Add-Warning([string]$Text) {
    $warnings.Add($Text)
    Show-Step "[!] $Text" -ForegroundColor Yellow
}

function ConvertTo-CleanPath([string]$Path) { "$Path".Trim().Trim('"', "'").Trim() }

function Format-Utc($Time) {
    if ($null -eq $Time) { return '' }
    ([datetime]$Time).ToString('yyyy-MM-dd HH:mm:ss', $inv)
}

# Evidence text is attacker-controlled: drop control characters, stop spreadsheet formulas.
function ConvertTo-SafeText([string]$Text) {
    $t = $Text -replace '[\x00-\x1f\x7f-\x9f\u2028\u2029]+', ' '
    if ($t -match '^([=+@]|-.)') { $t = "'" + $t }
    $t
}

function ConvertFrom-PercentEncoding([string]$Text) {
    $t = $Text
    if ($t.Contains('%')) {
        try { $t = [Uri]::UnescapeDataString($t) } catch { $t = $Text }
        $t = [regex]::Replace($t, '%u([0-9a-fA-F]{4})', { param($m) [string][char][Convert]::ToInt32($m.Groups[1].Value, 16) })
    }
    $t
}

# ---------- Detection rules ----------
$reLineSep  = '[\u0085\u2028\u2029]'
$reQuotes   = '[\u201c\u201d\uff02]'
$reDots     = '[/\\]\.{3,}(?=[/\\])'
$reVbCode   = 'Shared[\s+]+Sub|End[\s+]+Sub|Process\.Start|HttpContext\.Current|Shell[\s]*\(|CreateObject[\s]*\('
$reUrlId    = "'([0-9A-Za-z]{6,64})(?=[/\\])"
$fastFilter = New-Object regex ('%25[0-9a-fA-F]{2}|\.{3,}|WinSxS|aspnet_webadmin|%E2%80|%C2%85|%EF%BC%82|%u20|%u0085|%uff02|[\u0085\u2028\u2029\u201c\u201d\uff02]|Shared.{1,3}Sub|End.{1,3}Sub|Process\.Start|HttpContext|#Const|%23Const|#EndIf|%23EndIf|Sub.{1,3}New|%22,1|",1\)'), 'IgnoreCase, Compiled'
$reDoubleEnc   = '%25[0-9a-fA-F]{2}'   # %25xx double-encoded byte
# VB tokens that are normal words or code in many places ("Sub New", a #Const line): never a sign alone, only with other signs.
# They are NOT part of $reVbCode, which is also used on compiled files, where "Sub New" is in every VB class.
$reVbWeak      = '#Const|#EndIf|Sub[\s+]+New|:",1\)|=HttpContext\.'
$reTraversal   = '[/\\]\.\.[\s+]*[/\\]'  # /../  /..\  /.. /  /..+/  (%2e%2e, %5c and %20 are decoded first). A plain /../ alone is ignored.
$reOverlongUni = '%[Cc][0-9a-fA-F]%[Aa-fA-F][0-9a-fA-F]'  # e.g. %C0%AF overlong /
$reCmdInQuery  = '(?i)(cmd|powershell|pwsh|wscript|cscript|certutil|curl|wget|shutdown\s+/[rRsS]|chcp|net\s+stop|whoami|ipconfig|systeminfo|reg\s+query)[=&+%/ ]'
$reSuspectUA   = '(?i)(sqlmap|nikto|nmap|masscan|havij|acunetix|burpsuite|dirsearch|gobuster|nuclei|zgrab|curl/[0-7]|python-requests|go-http-client|libwww-perl|scrapy|wget/[0-9])'
$reWeirdVerb   = '^(?!GET|POST|HEAD|OPTIONS|PUT|DELETE|PATCH|TRACE|CONNECT)'

# 3 = suspicious, 5 or more = attack. Session URLs and long URLs alone never reach 3.
function Get-UriScore([string]$Uri) {
    $score = 0
    $signs = @()
    # The tool decodes a URI once before it gets here. $again is the second decoding: it shows what double encoding hides.
    $again = if ($Uri.Contains('%')) { ConvertFrom-PercentEncoding $Uri } else { $Uri }
    $dots = $Uri -match $reDots
    $winsxs = $Uri -match 'WinSxS'
    if ($dots)                          { $score += 3; $signs += 'dot-segments' }
    if ($winsxs)                        { $score += 3; $signs += 'WinSxS' }
    if ($Uri -match 'aspnet_webadmin')  { $score += 2; $signs += 'aspnet_webadmin' }
    # A line separator or quote that is still encoded after one decoding (%25E2%2580%25A8) is counted once, as the same sign.
    $sep = $true
    if ($Uri -match $reLineSep)         { $score += 3; $signs += 'unicode-line-break' }
    elseif ($again -match $reLineSep)   { $score += 3; $signs += 'double-enc-line-break' }
    else                                { $sep = $false }
    $quote = $true
    if ($Uri -match $reQuotes)          { $score += 1; $signs += 'unicode-quote' }
    elseif ($again -match $reQuotes)    { $score += 1; $signs += 'double-enc-quote' }
    else                                { $quote = $false }
    # A curly or fullwidth quote with a line separator in one URI is the shape of this exploit: a short probe alone is Attack.
    if ($sep -and $quote)               { $score += 2; $signs += 'quote+line-break' }
    $vb = $Uri -match $reVbCode
    if ($vb)                            { $score += 3; $signs += 'vb-code' }
    $weak = ($Uri -match $reVbWeak) -or ($again -match $reVbWeak)
    # A weak VB token counts only when another strong sign is there too (quotes alone do not count: "Sub New York" in a search).
    if ($weak -and ($vb -or $sep -or $dots -or $winsxs)) { $score += 2; $signs += 'vb-token' }
    # Two VB preprocessor directives together (#Const and #EndIf) are code, not a word: Suspicious on their own.
    if ($Uri -match '#Const' -and $Uri -match '#EndIf') { $score += 3; $signs += 'vb-directives' }
    if ($Uri -match '/\(X\(')           { $score += 1; $signs += 'cookieless-X' }
    $long = $Uri.Length -ge 150
    if ($long)                          { $score += 1; $signs += 'long-path' }
    # Traversal (/../ and its encoded forms) is a sign only with a long URI and a VB token, as in the Sigma rule. Alone it is ignored.
    if ($long -and ($vb -or $weak) -and (($Uri -match $reTraversal) -or ($again -match $reTraversal))) { $score += 4; $signs += 'traversal+vb+long' }
    if ($Uri -match $reDoubleEnc)        { $score += 3; $signs += 'double-enc' }
    if ($Uri -match $reOverlongUni)      { $score += 3; $signs += 'overlong-uni' }
    if ($Uri -match $reCmdInQuery)       { $score += 2; $signs += 'cmd-in-query' }
    [PSCustomObject]@{ Score = $score; Signs = $signs -join ',' }
}

function Get-PayloadInfo([string]$Payload) {
    $p = ($Payload -replace $reQuotes, '"') -replace '\s+', ' '
    $names = @([regex]::Matches($p, '"([^"]*\.[A-Za-z0-9]{1,5})"') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique) -join ', '
    $files = $names
    if ($names -and $p -match 'GetTempPath') { $names += ' (temp folder)' }
    $caps = [ordered]@{}

    if ($p -match 'Process\.Start|ProcessStartInfo|\bShell\s*\(|WScript\.Shell') {
        $prog = if ($p -match '(?:Process\.Start|ProcessStartInfo|\bShell)\s*\(\s*"([^"]+)"') { $Matches[1] } else { 'a program' }
        $from = if ($p -match '\b(Headers|Form|QueryString|Cookies|Params)\s*\(\s*"([^"]+)"') { ", arguments from $($Matches[1]) '$($Matches[2])'" } else { '' }
        $caps['COMMAND'] = "Runs $prog$from"
    }
    if ($p -match 'Assembly\.Load|Activator\.CreateInstance') { $caps['CODE LOAD'] = 'Loads code in memory' }
    if ($p -match 'WriteAll(Bytes|Text|Lines)|AppendAllText|StreamWriter|\.SaveAs\b|File\.(Create|Copy|Move)\b') { $caps['FILE WRITE'] = "Writes $(if ($names) { $names } else { 'a file' })" }
    if ($p -match 'WebClient|WebRequest|HttpClient|TcpClient|Net\.Sockets') { $caps['NETWORK'] = 'Makes a network connection' }
    if ($p -match 'ReadAll(Bytes|Text|Lines)|TransmitFile|StreamReader|OpenRead|\.WriteFile\b') { $caps['FILE READ'] = "Reads $(if ($names) { $names } else { 'a file' })" }
    if ($caps.Count -eq 0 -and $p -match '\.Write\s*\(') {
        $text = if ($p -match '\.Write\s*\(\s*"([^"]+)"') { "Prints '$($Matches[1])'" } else { 'Prints text' }
        if ($p -match 'MachineName') { $text += ' + machine name' }
        $caps['CHECK'] = $text
    }
    if ($caps.Count -eq 0) { $caps['UNCLASSIFIED'] = 'Injected content, no known action. Review by hand.' }
    $keys = @($caps.Keys)
    [PSCustomObject]@{ Action = $keys[0]; Details = $caps[$keys[0]]; Capabilities = $keys -join ', '; Files = $files }
}

# ---------- What is normal on a Windows web server ----------
# A name alone proves nothing, as attackers copy the names of Windows programs. Full path, parent and command line must fit too.
$winDir = '(?i)^(?:\\\?\?\\)?(?:[a-z]:|\\Device\\[^\\]+)\\Windows\\'
$netDir = 'Microsoft\.NET\\Framework(?:64)?\\v[\d.]+\\'
function Test-WebServer([string]$File) { $File -match ($winDir + '(?:System32|SysWOW64)\\inetsrv\\w3wp\.exe$') }

# The compilers that ASP.NET and PowerShell start by themselves, and the console window of a command.
function Test-Helper([string]$File, [string]$Parent, [string]$Command) {
    if ($File -match ($winDir + 'System32\\conhost\.exe$')) { return (-not $Command -or $Command -match '(?i)^"?(\\\?\?\\)?([a-z]:\\Windows\\System32\\)?conhost(\.exe)?"?\s+0x[0-9a-f]+(\s+-ForceV1)?\s*$') }
    if ($File -match ($winDir + $netDir + 'cvtres\.exe$')) { return $Parent -match ($winDir + $netDir + '(?:vbc|csc)\.exe$') }
    if ($File -notmatch ($winDir + $netDir + '(?:vbc|csc)\.exe$') -and $File -notmatch '(?i)\\bin\\roslyn\\(vbc|csc)\.exe$') { return $false }
    if (Test-WebServer $Parent) { return (-not $Command -or $Command -match '(?i)@"?[^"]*\\Temporary ASP\.NET Files\\[^"]*\.cmdline"?\s*$') }
    $Parent -match ($winDir + '(?:System32|SysWOW64)\\WindowsPowerShell\\v1\.0\\powershell\.exe$') -and $Command -match '(?i)^\S+\s+/noconfig\s+/fullpaths\s+@"?[^"]*\\Temp\\([^"\\]+\\)?[a-z0-9_-]{8}\.cmdline"?\s*$'
}

# DISM copies itself to a new folder with a random name and starts DismHost.exe there.
function Test-DismHost([string]$File, [string]$Parent, [string]$Command) {
    $File -match '(?i)^[a-z]:\\.*\\Temp\\[0-9A-F]{8}(-[0-9A-F]{4}){3}-[0-9A-F]{12}\\DismHost\.exe$' -and $Parent -match ($winDir + '(?:System32|SysWOW64)\\Dism\.exe$') -and
        $Command -match ('(?i)^"?' + [regex]::Escape($File) + '"?\s+\{[0-9A-F-]{36}\}\s*$')
}

# Files that ASP.NET, PowerShell and .NET make by themselves. Returns who made it, or nothing.
function Get-NormalFile([string]$File) {
    $f = $File -replace '^[A-Za-z]:', ''
    if ($f -match ('(?i)^\\Windows\\' + $netDir + 'Temporary ASP\.NET Files\\') -and
        $f -match '(?i)\\(App_\w+[\w.-]*|[a-z0-9_-]{8}(\.\d+)?|[\w.-]+\.(aspx|asax|ascx|ashx|asmx|master|cshtml)(\.[0-9a-f]+)+)\.(dll|pdb|cs|vb|compiled|ccu|res|cmdline|out|err|tmp)$|\\assembly\\(dl3|temp)\\.*\.dll$') { 'ASP.NET' }
    elseif ($f -match '(?i)\\Temp\\(\d+\\)?__PSScriptPolicyTest_[a-z0-9]{8}\.[a-z0-9]{3}\.psm?1$') { 'PowerShell' }
    elseif ($f -match '(?i)\\AppData\\Local\\Microsoft\\Windows\\PowerShell\\([\w-]+\\)?(StartupProfileData-\w+|ModuleAnalysisCache|PowerShell_AnalysisCacheEntry_[\w-]+)$') { 'PowerShell' }
    elseif ($f -match '(?i)^\\Windows\\assembly\\NativeImages_v[\d.]+_(32|64)\\([^\\]+\\[0-9a-f]{32}|Temp\\[0-9a-f]+-[0-9a-f]+)\\[^\\]+\.(dll|exe)(\.aux)?$') { '.NET' }
    elseif ($f -match '(?i)\\Microsoft\\CLR_v[\d.]+(_32)?\\UsageLogs\\[^\\]+\.log$') { '.NET' }
}

# Script text that PowerShell runs by itself. It must match to the end, so nothing can hide behind a normal beginning.
function Test-BuiltInScript([string]$Text, [string]$File) {
    if ($File -match ($winDir + '(?:System32|SysWOW64)\\WindowsPowerShell\\v1\.0\\Modules\\')) { return $true }
    $one = ($Text -replace '\s+', ' ').Trim()
    if ($one -match '^\{ ?Set-StrictMode -Version 1; \$(_|this)(\.\w+)+ ?\}$|^\$global:\?$|^prompt$') { return $true }
    if ($one -match '^# Localized \S+ \S+ [AP]M \(GMT\) [\d.:]+ \w+\.psd1 ' -and $Text -match "(?s)^[^']*ConvertFrom-StringData @'(?:(?!'@).)*'@(.*)`$") { return -not @($Matches[1] -split '[\r\n]+' | Where-Object { $_.Trim() -and $_.Trim() -notmatch '^#' }).Count }
    $one -match '^#requires -version 3\.0 try \{ Microsoft\.PowerShell\.Core\\Set-StrictMode' -and $one -match '__cmdletization_' -and $one -notmatch '(?i)\bIEX\b|Invoke-Expression|FromBase64|Net\.WebClient|Invoke-WebRequest|DownloadString|Start-Process|DllImport|Reflection\.Assembly'
}

$systemPrograms = '^(svchost|lsass|csrss|smss|services|winlogon|wininit|explorer|spoolsv|taskhostw?|dllhost|conhost|rundll32|lsm|dwm|w3wp|sihost|ctfmon|userinit|runtimebroker|searchindexer|msmpeng|wuauclt)\.exe$'
function Test-FakeName([string]$File) {      # a Windows name in the wrong folder: Confirmed or Likely
    if ($File -notmatch '[\\/]' -or $File.StartsWith('?')) { return '' }      # folder not known
    $leaf = ($File -split '[\\/]')[-1]
    if ($leaf -match $systemPrograms) {
        # Each has one right place. A svchost.exe in a folder below System32 is as wrong as one in Temp.
        $place = if ($leaf -eq 'w3wp.exe') { '(System32|SysWOW64)\\inetsrv\\[^\\]+' } elseif ($leaf -eq 'explorer.exe') { '(SysWOW64\\)?[^\\]+' } else { '(System32|SysWOW64)\\[^\\]+' }
        if ($File -match "(?i)^([A-Z]:)?\\(Windows\.old\\)?Windows\\($place|(WinSxS|servicing|SoftwareDistribution|CbsTemp)\\.+)$") { return '' }
        if ($leaf -eq 'msmpeng.exe' -and $File -match '(?i)^([A-Z]:)?\\(Program Files|ProgramData\\Microsoft)\\Windows Defender\\') { return '' }
        return 'Confirmed'
    }
    if ($File -match '(?i)^([A-Z]:)?\\(Windows\\(System32|SysWOW64|WinSxS|servicing|SoftwareDistribution)|Program Files( \(x86\))?|ProgramData\\Microsoft\\Windows Defender)\\') { return '' }
    if ($leaf -match '(?i)^(windows|microsoft|win|ms)[\w-]*(update|defender|security|service|helper|driver)\w*\.(exe|dll)$') { 'Likely' }
}
function Test-WebFolder([string]$File) { foreach ($w in $webFolders) { if ($File.StartsWith($w, [StringComparison]::OrdinalIgnoreCase)) { return $true } }; $false }

# ---------- Banner ----------
function Show-NemesIISBanner {
    if ($Quiet) { return }
    $e = [char]27
    $c = "${e}[96m"
    $y = "${e}[93m"
    $r = "${e}[0m"
    @(
        ''
        "${c}  ╔══════════════════════════════════════════════════════════════════╗${r}"
        "${c}  ║${r}                                                                  ${c}║${r}"
        "${c}  ║${y}  ███╗   ██╗███████╗███╗   ███╗███████╗███████╗ ██╗ ██╗ ███████╗  ${c}║${r}"
        "${c}  ║${y}  ████╗  ██║██╔════╝████╗ ████║██╔════╝██╔════╝ ██║ ██║ ██╔════╝  ${c}║${r}"
        "${c}  ║${y}  ██╔██╗ ██║█████╗  ██╔████╔██║█████╗  ███████╗ ██║ ██║ ███████╗  ${c}║${r}"
        "${c}  ║${y}  ██║╚██╗██║██╔══╝  ██║╚██╔╝██║██╔══╝  ╚════██║ ██║ ██║ ╚════██║  ${c}║${r}"
        "${c}  ║${y}  ██║ ╚████║███████╗██║ ╚═╝ ██║███████╗███████║ ██║ ██║ ███████║  ${c}║${r}"
        "${c}  ║${y}  ╚═╝  ╚═══╝╚══════╝╚═╝     ╚═╝╚══════╝╚══════╝ ╚═╝ ╚═╝ ╚══════╝  ${c}║${r}"
        "${c}  ║${r}                                                                  ${c}║${r}"
        "${c}  ║${r}           H U N T E R   •   CVE-2026-142748   •   v4.0           ${c}║${r}"
        "${c}  ║${r}                                                                  ${c}║${r}"
        "${c}  ╚══════════════════════════════════════════════════════════════════╝${r}"
        ''
    ) | ForEach-Object { Write-Host $_ }
}

# ---------- Help ----------
function Show-Usage {
    Write-Host "`n  NemesIIS Hunter v4.0  |  CVE-2026-142748" -ForegroundColor Cyan
    foreach ($line in @'

HOW IT WORKS
  1. Reads the .compiled files that the attack leaves in 'Temporary ASP.NET Files'.
  2. Finds the web request behind each one in the IIS logs, which gives the attacker's IP.
  3. Finds what that IP did on the server in the event logs, with Hayabusa alerts if you have it.
  4. Follows the files it dropped, renamed or deleted in $MFT and $J.
  5. Looks up the SHA1 of files and programs in Sysmon, then in Amcache.
  6. Names the MITRE ATT&CK techniques and writes one timeline.
  It only reads the evidence, and it never asks questions.

USAGE
  .\NemesIIS_Hunter.ps1 -Path <folder> [other arguments]

START WITH
  -Path <folder>            Folder with the collected files (the one that holds C\Windows and C\inetpub).
                            -Path . is the current folder. -Path C:\ checks this computer.

ONLY IF SOMETHING IS NOT FOUND, OR IS SOMEWHERE ELSE
  -CompiledPath <folder>    'Temporary ASP.NET Files' folder
  -IisLogPath <path>        IIS logs. none = skip
  -EventLogPath <folder>    Windows event logs (.evtx)
  -FileSystemPath <folder>  Folder with $MFT and $Extend\$J, or the CSV files of MFTECmd. none = skip
  -HayabusaPath <path>      Hayabusa program, its folder, or its CSV/JSON results. none = skip
  -AmcachePath <path>       Amcache.hve, its folder, or the CSV files of AmcacheParser. none = skip
  -HttpErrPath <path>       HTTP.sys error logs (HTTPERR, refused requests). none = skip
  -ToolsPath <folder>       Folder with Hayabusa, MFTECmd.exe and AmcacheParser.exe. If left out: next to
                            this script, on the Desktop, and in PATH

SKIP A SOURCE (for this run only)
  -NoIisLogs                Do not read the IIS logs (then there are no IP addresses)
  -NoEventLogs              Do not read event logs or run Hayabusa (same as -EventScan None)
  -NoSysmon                 Read the event logs, but not the Sysmon log
  -NoHayabusa               Do not run or read Hayabusa
  -NoMft                    No file history from $MFT and $J
  -NoAmcache                No SHA1 from Amcache
  -NoHttpErr                No HTTP.sys error logs (refused requests)

HOW MUCH IT READS AND SHOWS
  -EventScan <mode>         Aggressive (default) = all event logs, Lightweight = main ones, None = skip
  -Quiet                    Shows only the summary at the end

RESULTS
  -OutputDir <folder>       Where to save the results. Default: a new folder on the Desktop
  -Format <type>            CSV (default) or JSON

TIME MATCHING (rarely needed)
  -FileTimeOffsetHours <n>  Hours to add to file times to reach UTC. Measured by itself if left out
  -MaxGapSeconds <n>        Longest gap between a request and its file, if there is no ID. Default 5

  -Help, -h                 This help

EXAMPLES
  .\NemesIIS_Hunter.ps1 -Path "D:\case\Artifacts"
  .\NemesIIS_Hunter.ps1 -Path "D:\case\Artifacts" -Quiet
  .\NemesIIS_Hunter.ps1 -Path "D:\case\Artifacts" -ToolsPath "D:\tools" -OutputDir "D:\case\results"

  What the result columns mean:  Get-Help .\NemesIIS_Hunter.ps1 -Full

'@ -split '\r?\n') { if ($line -cmatch '^[A-Z]') { Write-Host $line -ForegroundColor Yellow } else { Write-Host $line } }
}
if ($Help -or $Path -in '--help', '/?', '/h', '/help', 'help') { Show-Usage; return }
if (-not $PSBoundParameters.Count) { Show-Usage; Write-Host "[!] No argument given, so nothing was searched. Give at least -Path <folder>.`n" -ForegroundColor Red; return }

# ---------- Input ----------
if (-not $Quiet) { Show-NemesIISBanner } else { Show-Step "`n  NemesIIS Hunter v4.0  |  CVE-2026-142748`n" -ForegroundColor Cyan }

foreach ($c in @(@('Format', $Format, 'CSV', 'JSON'), @('EventScan', $EventScan, 'Lightweight', 'Aggressive'))) {
    if ($c[1] -and $c[1] -ne $(if ($c[0] -eq 'EventScan') { 'None' }) -and $c[1] -notin $c[2], $c[3]) { Write-Host "[!] -$($c[0]) must be $($c[2]) or $($c[3])." -ForegroundColor Red; return }
}
# A skip switch with a real path or setting for the same source is a conflict. "none" is allowed.
foreach ($c in @(
        @('NoIisLogs', $NoIisLogs, 'IisLogPath', $IisLogPath), @('NoEventLogs', $NoEventLogs, 'EventLogPath', $EventLogPath),
        @('NoEventLogs', $NoEventLogs, 'EventScan', $EventScan), @('NoEventLogs', $NoEventLogs, 'HayabusaPath', $HayabusaPath),
        @('NoHayabusa', $NoHayabusa, 'HayabusaPath', $HayabusaPath), @('NoMft', $NoMft, 'FileSystemPath', $FileSystemPath),
        @('NoAmcache', $NoAmcache, 'AmcachePath', $AmcachePath), @('NoHttpErr', $NoHttpErr, 'HttpErrPath', $HttpErrPath))) {
    $value = "$($c[3])".Trim()
    if ([bool]$c[1] -and $value -and $value -ine 'none') { Write-Host "[!] -$($c[0]) and -$($c[2]) cannot be used together. Leave one out." -ForegroundColor Red; return }
}
$skipped = @()
if ($NoIisLogs)   { $IisLogPath = 'none';     $skipped += 'IIS logs (-NoIisLogs)' }
if ($NoEventLogs) { $EventScan = 'None';      $skipped += 'event logs and Hayabusa (-NoEventLogs)' }
if ($NoSysmon)    { $skipped += 'Sysmon (-NoSysmon)' }
if ($NoHayabusa)  { $HayabusaPath = 'none';   $skipped += 'Hayabusa (-NoHayabusa)' }
if ($NoMft)       { $FileSystemPath = 'none'; $skipped += '$MFT and $J (-NoMft)' }
if ($NoAmcache)   { $AmcachePath = 'none';    $skipped += 'Amcache (-NoAmcache)' }
if ($NoHttpErr)  { $HttpErrPath = 'none';   $skipped += 'HTTP.sys error logs (-NoHttpErr)' }
if (-not $Format) { $Format = 'CSV' }
if (-not $EventScan) { $EventScan = 'Aggressive' }

$Path         = ConvertTo-CleanPath $Path
$CompiledPath = ConvertTo-CleanPath $CompiledPath
$IisLogPath   = ConvertTo-CleanPath $IisLogPath
$EventLogPath = ConvertTo-CleanPath $EventLogPath
$HayabusaPath = ConvertTo-CleanPath $HayabusaPath
$OutputDir    = ConvertTo-CleanPath $OutputDir
$FileSystemPath = ConvertTo-CleanPath $FileSystemPath
$AmcachePath  = ConvertTo-CleanPath $AmcachePath
$HttpErrPath = ConvertTo-CleanPath $HttpErrPath
$ToolsPath    = ConvertTo-CleanPath $ToolsPath
if ($ToolsPath -and -not (Test-Path -LiteralPath $ToolsPath -PathType Container)) { Write-Host "[!] Folder not found: $ToolsPath" -ForegroundColor Red; return }

# ---------- 0. Find what was not given ----------
function Get-Folders([string]$In, [string]$Name) { @(Get-ChildItem -LiteralPath $In -Recurse -Force -Directory -Filter $Name -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName }) }
function Get-WindowsBase([string]$Folder) { if ($Folder -match '(?i)^(.+?)\\Windows\\Microsoft\.NET(\\|$)') { $Matches[1] } else { '' } }

$desktop = [Environment]::GetFolderPath('Desktop')
$area = ''      # the collection the files belong to
if (-not $CompiledPath) {
    $givenPath = $Path
    if ($Path) {
        if (-not (Test-Path -LiteralPath $Path -PathType Container)) { Write-Host "[!] Folder not found: $Path" -ForegroundColor Red; return }
        $places = @((Resolve-Path -LiteralPath $Path).ProviderPath)
    } else {
        # Never search a whole drive, the Windows folder or a whole user profile unasked.
        $places = @(@((Get-Location -PSProvider FileSystem).ProviderPath, $PSScriptRoot, $desktop) | Where-Object {
            $_ -and $_.Length -gt 3 -and $_.TrimEnd('\') -ne $env:USERPROFILE -and -not "$_\".StartsWith("$env:windir\", [StringComparison]::OrdinalIgnoreCase)
        } | Select-Object -Unique)
    }
    $temps = @()
    foreach ($place in $places) {
        Show-Step "[*] Looking for collected files in $place" -ForegroundColor Cyan
        $direct = @(@($place, (Join-Path $place 'C')) | ForEach-Object { Join-Path $_ 'Windows\Microsoft.NET' } | Where-Object { Test-Path -LiteralPath $_ })
        $temps = @($(if ($direct.Count) { $direct[0] } else { $place }) | ForEach-Object { Get-Folders $_ 'Temporary ASP.NET Files' } | Where-Object {
            @(Get-ChildItem -LiteralPath $_ -Recurse -Force -File -Filter '*.compiled' -ErrorAction SilentlyContinue | Select-Object -First 1).Count
        })
        if ($temps.Count) { break }
    }
    if (-not $temps.Count) {
        Write-Host "[!] No 'Temporary ASP.NET Files' folder with .compiled files was found in: $($places -join '; ')" -ForegroundColor Red
        Write-Host '    Give the folder with the collected files:  .\NemesIIS_Hunter.ps1 -Path "D:\case\Artifacts"'
        return
    }
    $bases = @($temps | ForEach-Object { Get-WindowsBase $_ } | Select-Object -Unique)
    if ($temps.Count -gt 1 -and ($bases.Count -gt 1 -or -not $bases[0])) {
        Write-Host "[!] Found more than one collection. Choose one with -Path$(if (-not $bases[0]) { ' or -CompiledPath' }):" -ForegroundColor Red
        $temps | ForEach-Object { Write-Host "    $_" }
        return
    }
    $CompiledPath = if ($temps.Count -eq 1) { $temps[0] } else { Join-Path $bases[0] 'Windows\Microsoft.NET' }
    $area = if ($bases[0]) { $bases[0] } else { $place }
} else { $area = Get-WindowsBase $CompiledPath }

# Web and log folders that are not in C:\inetpub are named in the IIS settings, if those were collected.
$webFolders = @('\inetpub\'); $iisSettings = ''
if ($area) {
    $configFile = Join-Path $area 'Windows\System32\inetsrv\config\applicationHost.config'
    if (Test-Path -LiteralPath $configFile -PathType Leaf) {
        try { $iisSettings = [IO.File]::ReadAllText($configFile) } catch { Add-Warning "Could not read the IIS settings: $($_.Exception.Message)" }
        $webFolders += @([regex]::Matches($iisSettings, '(?i)\sphysicalPath="([^"]+)"') | ForEach-Object { ([Net.WebUtility]::HtmlDecode($_.Groups[1].Value) -replace '(?i)^(%SystemDrive%|[a-z]:)', '' -replace '(?i)^%(SystemRoot|windir)%', '\Windows').TrimEnd('\') + '\' } | Where-Object { $_.Length -gt 2 -and $_ -match '^\\[^\\]' })
        $webFolders = @($webFolders | Select-Object -Unique)
    }
    if (-not $IisLogPath) {
        $found = @(Join-Path $area 'inetpub\logs\LogFiles' | Where-Object { Test-Path -LiteralPath $_ })
        if (-not $found.Count) {
            $found = @([regex]::Matches($iisSettings, '(?i)<logFile\b[^>]*\sdirectory="([^"]+)"') | ForEach-Object { $dir = $_.Groups[1].Value -replace '(?i)^%SystemDrive%', 'C:'; if ($area.Length -le 3) { $dir } else { Join-Path $area ($dir -replace '^[A-Za-z]:\\?', '') } } | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -Unique)
        }
        if (-not $found.Count -and $area.Length -gt 3) { $found = @(Get-Folders $area 'W3SVC*' | Split-Path -Parent | Select-Object -Unique) }
        if ($found.Count -eq 1) { $IisLogPath = $found[0] }
        else { Add-Warning "$(if ($found.Count) { "Several IIS log folders were found ($($found -join '; '))" } else { 'No IIS logs were found' }). Give the right folder with -IisLogPath." }
    }
    if (-not $EventLogPath -and $EventScan -ne 'None') {
        $found = @(Join-Path $area 'Windows\System32\winevt\Logs' | Where-Object { Test-Path -LiteralPath $_ })
        if (-not $found.Count -and $area.Length -gt 3) { $found = @(Get-ChildItem -LiteralPath $area -Recurse -Force -File -Filter '*.evtx' -ErrorAction SilentlyContinue | Where-Object { $_.BaseName -eq 'Security' -or $_.BaseName -match 'Sysmon' } | ForEach-Object { $_.DirectoryName } | Select-Object -Unique) }
        if ($found.Count -eq 1) { $EventLogPath = $found[0] }
        else { Add-Warning "$(if ($found.Count) { "Several event log folders were found ($($found -join '; '))" } else { 'No event logs were found' }). Give the right folder with -EventLogPath." }
    }
}
if ($EventScan -eq 'None') { $EventLogPath = '' }
if ($EventScan -eq 'None' -or $HayabusaPath -eq 'none') { $HayabusaPath = '' }
elseif (-not $HayabusaPath -and $EventLogPath) {
    # Only trusted places: a program lying among the evidence must never be started.
    $found = @(foreach ($place in @($PSScriptRoot, $desktop | Where-Object { $_ } | Select-Object -Unique)) {
        Get-ChildItem -LiteralPath $place -File -Filter 'hayabusa*.exe' -ErrorAction SilentlyContinue
        Get-ChildItem -LiteralPath $place -Directory -Filter 'hayabusa*' -ErrorAction SilentlyContinue | ForEach-Object { Get-ChildItem -LiteralPath $_.FullName -File -Filter 'hayabusa*.exe' -ErrorAction SilentlyContinue }
        if ($ToolsPath) { Get-ChildItem -LiteralPath $ToolsPath -Recurse -File -Filter 'hayabusa*.exe' -ErrorAction SilentlyContinue }
    }) + @(Get-Command 'hayabusa*.exe' -CommandType Application -ErrorAction SilentlyContinue | ForEach-Object { Get-Item -LiteralPath $_.Source })
    $found = @($found | Where-Object {
        (Test-Path -LiteralPath (Join-Path $_.DirectoryName 'rules')) -and -not ($area -and $_.FullName.StartsWith($area.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase))
    } | Sort-Object { if ($_.Name -match '(\d+\.\d+(\.\d+)?)') { [version]$Matches[1] } else { [version]'0.0' } } -Descending)
    if ($found.Count) { $HayabusaPath = $found[0].FullName }
    else { $notes.Add('Hayabusa was not found next to the script, on the Desktop or in PATH, so there are no alerts. Give it with -HayabusaPath.') }
}
# The newest copy next to the script, on the Desktop or in PATH, or in -ToolsPath. A program that lies among the evidence is never started.
function Find-Tool([string]$Exe) {
    $places = if ($ToolsPath) { @($ToolsPath) } else { @($PSScriptRoot, $desktop | Where-Object { $_ } | Select-Object -Unique) }
    $deep = if ($ToolsPath) { 20 } else { 3 }
    $tools = @(foreach ($place in $places) { Get-ChildItem -LiteralPath $place -Recurse -Depth $deep -File -Filter $Exe -ErrorAction SilentlyContinue }) + @(Get-Command $Exe -CommandType Application -ErrorAction SilentlyContinue | ForEach-Object { Get-Item -LiteralPath $_.Source })
    $inside = @(@($area, $FileSystemPath, $AmcachePath) | Where-Object { $_ -and $_.Length -gt 3 } | ForEach-Object { $_.TrimEnd('\') + '\' })
    $tools = @($tools | Where-Object { $t = $_.FullName; -not @($inside | Where-Object { $t.StartsWith($_, [StringComparison]::OrdinalIgnoreCase) }).Count } | Sort-Object { if ($_.VersionInfo.FileVersion -match '^\d+(\.\d+){1,3}') { [version]$Matches[0] } else { [version]'0.0' } } -Descending)
    if ($tools.Count) { $tools[0].FullName } else { '' }
}
# $MFT and $J, and the tool that reads them.
$mftFile = ''; $usnFile = ''; $fsTool = ''
if ($FileSystemPath -eq 'none') { $FileSystemPath = '' }
elseif (-not $FileSystemPath -and $area -and (Test-Path -LiteralPath (Join-Path $area '$MFT'))) { $FileSystemPath = $area }
elseif (-not $FileSystemPath) { $notes.Add('No $MFT was found in the collection, so there is no file history. Give its folder with -FileSystemPath.') }
if ($FileSystemPath) {
    if (-not (Test-Path -LiteralPath $FileSystemPath -PathType Container)) { Write-Host "[!] Folder not found: $FileSystemPath" -ForegroundColor Red; return }
    $FileSystemPath = (Resolve-Path -LiteralPath $FileSystemPath).ProviderPath
    $mftFile = @(Join-Path $FileSystemPath '$MFT' | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf })[0]
    $usnFile = @(@('$Extend\$J', '$J', '$Extend\$UsnJrnl$J', '$Extend\$UsnJrnl%3A$J') | ForEach-Object { Join-Path $FileSystemPath $_ } | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf })[0]
    if ($mftFile -or $usnFile) {
        $fsTool = Find-Tool 'MFTECmd.exe'
        if (-not $fsTool) { Add-Warning 'MFTECmd.exe was not found, so there is no file history. Put it next to this script or on the Desktop, or give its folder with -ToolsPath.'; $FileSystemPath = '' }
    }
    elseif (-not @(Get-ChildItem -LiteralPath $FileSystemPath -File -Filter '*.csv' -ErrorAction SilentlyContinue).Count) { Add-Warning "File system skipped: there is no `$MFT, `$J or MFTECmd CSV in $FileSystemPath."; $FileSystemPath = '' }
}
# Amcache, where Windows keeps the SHA1 of programs.
$amcacheFile = ''; $amcacheTool = ''
if ($AmcachePath -eq 'none') { $AmcachePath = '' }
elseif (-not $AmcachePath -and $area) { $AmcachePath = "$(Join-Path $area 'Windows\AppCompat\Programs\Amcache.hve' | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf })" }
if ($AmcachePath) {
    if (-not (Test-Path -LiteralPath $AmcachePath)) { Write-Host "[!] Path not found: $AmcachePath" -ForegroundColor Red; return }
    $AmcachePath = (Resolve-Path -LiteralPath $AmcachePath).ProviderPath
    if (Test-Path -LiteralPath $AmcachePath -PathType Leaf) { $amcacheFile = $AmcachePath; $AmcachePath = Split-Path $AmcachePath -Parent }
    elseif (Test-Path -LiteralPath (Join-Path $AmcachePath 'Amcache.hve') -PathType Leaf) { $amcacheFile = Join-Path $AmcachePath 'Amcache.hve' }
    elseif (-not @(Get-ChildItem -LiteralPath $AmcachePath -File -Filter '*.csv' -ErrorAction SilentlyContinue).Count) { Add-Warning "Amcache skipped: there is no Amcache.hve or AmcacheParser CSV in $AmcachePath."; $AmcachePath = '' }
    if ($amcacheFile) {
        $amcacheTool = Find-Tool 'AmcacheParser.exe'
        if (-not $amcacheTool) { $notes.Add('AmcacheParser.exe was not found, so FileSHA1 comes from Sysmon only. Put it next to this script or on the Desktop, or give its folder with -ToolsPath.'); $AmcachePath = '' }
    }
}
if ($IisLogPath -eq 'none') { $IisLogPath = '' }
if ($HttpErrPath -eq 'none') { $HttpErrPath = '' }
elseif (-not $HttpErrPath -and $area) { $HttpErrPath = "$(Join-Path $area 'Windows\System32\LogFiles\HTTPERR' | Where-Object { Test-Path -LiteralPath $_ -PathType Container })" }
foreach ($p in @($CompiledPath, $IisLogPath, $EventLogPath, $HayabusaPath, $HttpErrPath)) {
    if ($p -and -not (Test-Path -LiteralPath $p)) { Write-Host "[!] Path not found: $p" -ForegroundColor Red; return }
}
$CompiledPath = (Resolve-Path -LiteralPath $CompiledPath).ProviderPath
if ($EventLogPath) { $EventLogPath = (Resolve-Path -LiteralPath $EventLogPath).ProviderPath }
if ($IisLogPath) { $IisLogPath = (Resolve-Path -LiteralPath $IisLogPath).ProviderPath }
if ($HttpErrPath) { $HttpErrPath = (Resolve-Path -LiteralPath $HttpErrPath).ProviderPath }

if ($HayabusaPath) {
    $HayabusaPath = (Resolve-Path -LiteralPath $HayabusaPath).ProviderPath
    if (Test-Path -LiteralPath $HayabusaPath -PathType Container) {
        $found = @(Get-ChildItem -LiteralPath $HayabusaPath -File -Filter 'hayabusa*.exe')
        if ($found.Count -ne 1) { Write-Host "[!] Found $($found.Count) Hayabusa programs in $HayabusaPath. Give the full path of one with -HayabusaPath." -ForegroundColor Red; return }
        $HayabusaPath = $found[0].FullName
    }
    if ([IO.Path]::GetExtension($HayabusaPath) -in '.html', '.htm') { Write-Host '[!] The Hayabusa HTML report is only a summary without event numbers. Give the CSV, JSON or JSONL results.' -ForegroundColor Red; return }
    if (-not $EventLogPath) { Add-Warning 'Hayabusa skipped: it needs the event logs folder.'; $HayabusaPath = '' }
}

if (-not $OutputDir) {
    $OutputDir = Join-Path $desktop ('NemesIIS_Hunter_' + (Get-Date).ToString('yyyyMMdd_HHmmss', $inv))
}
$OutputDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDir)
foreach ($p in @($CompiledPath, $IisLogPath, $EventLogPath, $AmcachePath, $HttpErrPath) + @(if ($mftFile -and $FileSystemPath.Length -gt 3) { $FileSystemPath })) {
    if ($p -and ($OutputDir.TrimEnd('\') + '\').StartsWith($p.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) {
        Write-Host '[!] The output folder is inside the evidence folder. Choose another one with -OutputDir.' -ForegroundColor Red
        return
    }
}

Show-Step "    Compiled files : $CompiledPath"
Show-Step "    IIS logs       : $(if ($IisLogPath) { $IisLogPath } else { '(none)' })"
Show-Step "    HTTPERR logs   : $(if ($HttpErrPath) { $HttpErrPath } else { '(none)' })"
Show-Step "    Event logs     : $(if ($EventLogPath) { "$EventLogPath ($EventScan)" } else { '(none)' })"
Show-Step "    Hayabusa       : $(if ($HayabusaPath) { $HayabusaPath } else { '(none)' })"
Show-Step "    File system    : $(if ($FileSystemPath) { "$FileSystemPath$(if ($fsTool) { " (with $fsTool)" })" } else { '(none)' })"
Show-Step "    Amcache        : $(if ($amcacheFile) { "$amcacheFile (with $amcacheTool)" } elseif ($AmcachePath) { $AmcachePath } else { '(none)' })"
if ($skipped.Count) { Show-Step "    Skipped        : $($skipped -join ', ')" }
Show-Step "    Results        : $OutputDir`n"

# ---------- 1. .compiled files ----------
Show-Step '[*] Reading .compiled files...' -ForegroundColor Cyan
$files = New-Object 'Collections.Generic.List[object]'
$listErrors = @()
foreach ($f in @(Get-ChildItem -LiteralPath $CompiledPath -Recurse -Force -File -ErrorAction SilentlyContinue -ErrorVariable +listErrors | Where-Object { $_.Extension -eq '.compiled' })) {
    try {
        $raw  = [IO.File]::ReadAllText($f.FullName)
        $hash = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash
    } catch { Add-Warning "Could not read $($f.FullName): $($_.Exception.Message)"; continue }

    $text = ConvertFrom-PercentEncoding ([Net.WebUtility]::HtmlDecode($raw))
    $suspicious = ($text -match $reLineSep) -or ($text -match $reVbCode) -or (($text -match $reDots) -and ($text -match 'WinSxS|aspnet_webadmin'))

    $payload = ''
    if ($text -match '(?s)Shared\s+Sub\s+New(?:\s*\(\s*\))?(.*?)End\s+Sub') { $payload = $Matches[1].Trim() }
    elseif ($suspicious -and $raw -match 'virtualPath="([^"]*)"') { $payload = ConvertFrom-PercentEncoding ([Net.WebUtility]::HtmlDecode($Matches[1])) }

    $words = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($m in [regex]::Matches($text, '[0-9A-Za-z]{6,64}')) { [void]$words.Add($m.Value) }

    $files.Add([PSCustomObject]@{
        Path = $f.FullName; SHA256 = $hash; Time = $f.LastWriteTimeUtc
        Suspicious = $suspicious; Payload = $payload; Words = $words
        HasId = ($text -match $reUrlId); Request = $null; Match = 'None'
    })
}
if ($listErrors.Count) { Add-Warning "$($listErrors.Count) item(s) under the .compiled folder could not be listed." }
Show-Step "[+] $($files.Count) .compiled files, $(@($files | Where-Object { $_.Suspicious }).Count) with injected content"

# ---------- 2. IIS logs ----------
$requests  = New-Object 'Collections.Generic.List[object]'
$lineTotal = 0
$standard  = 'date time s-sitename s-computername s-ip cs-method cs-uri-stem cs-uri-query cs-uri s-port cs-username c-ip c-port cs-version cs(User-Agent) cs(Cookie) cs(Referer) cs-host sc-status sc-substatus sc-win32-status sc-bytes cs-bytes time-taken s-siteid s-reason s-queuename' -split ' '
$logs = @()
if ($IisLogPath -or $HttpErrPath) {
    Show-Step '[*] Reading IIS logs...' -ForegroundColor Cyan
    $listErrors = @()
    $logs = @(if ($IisLogPath) { Get-ChildItem -LiteralPath $IisLogPath -Recurse -Force -File -ErrorAction SilentlyContinue -ErrorVariable +listErrors | Where-Object { $_.Extension -eq '.log' } | Sort-Object FullName })
    if ($HttpErrPath) { $logs += @(Get-ChildItem -LiteralPath $HttpErrPath -Recurse -Force -File -ErrorAction SilentlyContinue -ErrorVariable +listErrors | Where-Object { $_.Name -like 'httperr*.log' } | Sort-Object FullName) }
    if ($listErrors.Count) { Add-Warning "$($listErrors.Count) item(s) under the IIS log folder could not be listed." }
    if (-not $logs.Count) { Add-Warning 'No .log files found in the IIS or HTTPERR log path.' }
    foreach ($log in $logs) {
        $reader = $null
        try {
            $stream = New-Object IO.FileStream ($log.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite, Delete')
            $reader = New-Object IO.StreamReader ($stream, [Text.Encoding]::UTF8)
            $n = 0; $cols = $null; $count = 0; $noHeader = 0; $damaged = 0
            while ($null -ne ($line = $reader.ReadLine())) {
                $n++
                if ($line.StartsWith('#')) {
                    # IIS writes a new header when it restarts or its fields change.
                    if ($line.StartsWith('#Fields:')) {
                        $names = @($line.Substring(8).Trim() -split ' +')
                        $cols = @{}; $count = $names.Count
                        for ($i = 0; $i -lt $count; $i++) { $cols[$names[$i]] = $i }
                    }
                    continue
                }
                if (-not $line.Trim()) { continue }
                $lineTotal++
                if ($null -eq $cols) { $noHeader++; continue }
                if (-not $fastFilter.IsMatch($line)) { continue }

                $v = $line.Split(' ')
                $whole = $v.Count -eq $count
                $get = { param($name) if ($whole -and $cols.ContainsKey($name)) { $v[$cols[$name]] } else { '' } }
                $uri = & $get 'cs-uri-stem'
                if (-not $uri) { $uri = & $get 'cs-uri' }
                $query = & $get 'cs-uri-query'
                if ($query -and $query -ne '-') { $uri += '?' + $query }
                if (-not $whole) { $uri = $line }       # damaged line: keep it, do not guess columns

                $decoded = ConvertFrom-PercentEncoding $uri
                $s = Get-UriScore $decoded
                # Request-level adjustments (UA, HTTP verb, 5xx) independent of URI
                $reqScore = $s.Score; $reqSigns = @($s.Signs -split ',' | Where-Object { $_ })
                $ua = & $get 'cs(User-Agent)'
                if ($ua -and $ua -match $reSuspectUA)  { $reqScore += 2; $reqSigns += 'suspect-ua' }
                $method = & $get 'cs-method'
                if ($method -and $method -match $reWeirdVerb) { $reqScore += 2; $reqSigns += 'weird-verb' }
                $status = & $get 'sc-status'
                if ($status -match '^5') { $reqScore += 1; $reqSigns += '5xx' }
                if ($reqScore -lt 3) { continue }
                if (-not $whole) { $damaged++ }

                $time = [datetime]::MinValue
                $stamp = if ($whole) { "$(& $get 'date') $(& $get 'time')" } else { "$($v[0]) $($v[1])" }
                $okTime = [datetime]::TryParseExact($stamp, 'yyyy-MM-dd HH:mm:ss', $inv, [Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal', [ref]$time)
                $extra = if ($whole) { @($cols.Keys | Where-Object { $standard -notcontains $_ -and $v[$cols[$_]] -ne '-' } | Sort-Object | ForEach-Object { "$_=$($v[$cols[$_]])" }) -join '; ' } else { 'damaged log line' }

                $requests.Add([PSCustomObject]@{
                    Time = $(if ($okTime) { $time } else { $null }); SourceIP = & $get 'c-ip'; Method = & $get 'cs-method'
                    Status = & $get 'sc-status'; UserAgent = & $get 'cs(User-Agent)'; URI = $uri; Extra = $extra
                    Score = $reqScore; Signs = ($reqSigns -join ','); Log = $log.FullName; Line = $n
                    Id = $(if ($decoded -match $reUrlId) { $Matches[1] } else { '' }); Used = $false; Refused = ($log.Name -like 'httperr*')
                })
            }
            if ($noHeader) { Add-Warning "$($log.Name): $noHeader line(s) without a #Fields header were not checked." }
            if ($damaged) { Add-Warning "$($log.Name): $damaged suspicious line(s) have the wrong number of columns. Kept without IP or status." }
        } catch { Add-Warning "Could not finish reading $($log.FullName): $($_.Exception.Message)" }
        finally { if ($reader) { $reader.Dispose() } }
    }
    Show-Step "[+] $lineTotal log lines, $($requests.Count) suspicious requests"
    if (-not $requests.Count) { Add-Warning 'No suspicious IIS requests found. Results come from the .compiled files only.' }
}

# ---------- 3a. Exact match on the request ID ----------
$byId = @{}
foreach ($r in $requests) {
    if (-not $r.Id -or $r.Refused) { continue }
    if (-not $byId.ContainsKey($r.Id)) { $byId[$r.Id] = New-Object 'Collections.Generic.List[object]' }
    $byId[$r.Id].Add($r)
}
foreach ($f in $files) {
    $hit = New-Object 'Collections.Generic.List[object]'; foreach ($word in $f.Words) { if ($byId.ContainsKey($word)) { $hit.AddRange($byId[$word]) } }
    if (-not $hit.Count) { continue }
    # The first request with an ID is taken as the one that caused the compile.
    $f.Request = @($hit | Sort-Object Time, Log, Line)[0]
    $f.Request.Used = $true
    $f.Match = 'Exact'
    $f.Suspicious = $true
}
$shared = @($files | Where-Object { $_.Match -eq 'Exact' } | Group-Object { "$($_.Request.Log)|$($_.Request.Line)" } | Where-Object { $_.Count -gt 1 })
if ($shared.Count) { Add-Warning "$($shared.Count) request ID(s) appear in more than one .compiled file." }

# ---------- 3b. Clock check ----------
$exact = @($files | Where-Object { $_.Match -eq 'Exact' -and $_.Request.Time })
$measured = $null
if ($exact.Count -ge 3) {
    $gaps = @($exact | ForEach-Object { ($_.Request.Time - $_.Time).TotalSeconds } | Sort-Object)
    $measured = [Math]::Round($gaps[[int][Math]::Floor($gaps.Count / 2)], 1)
}
$offset = 0.0
if ($PSBoundParameters.ContainsKey('FileTimeOffsetHours')) { $offset = $FileTimeOffsetHours * 3600 }
elseif ($null -ne $measured -and [Math]::Abs($measured) -ge 60) {
    $offset = [Math]::Round($measured / 60) * 60
    Add-Warning "File times are $([Math]::Round($offset / 3600, 2)) hour(s) from the IIS logs. Corrected using $($exact.Count) exact matches."
}
$injected = @($files | Where-Object { $_.Suspicious })
$rounded = $injected.Count -ge 8 -and -not @($injected | Where-Object { $_.Time.Ticks % 20000000 }).Count
if ($rounded -and @($injected | Where-Object { $_.Match -ne 'Exact' }).Count) { Add-Warning 'Some files have no request ID and were matched by time, but the file times in this copy are rounded to 2 seconds. Those matches are less certain.' }

# ---------- 3c. Time match for the rest, each request used once ----------
$early = if ($rounded) { 2 } else { 1 }
$pairs = @(foreach ($f in $injected) {
    if ($f.Match -eq 'Exact') { continue }
    foreach ($r in $requests) {
        if ($r.Used -or $r.Refused -or $null -eq $r.Time -or ($r.Id -and $f.HasId)) { continue }   # two different IDs can never match
        $gap = ($r.Time - $f.Time).TotalSeconds - $offset
        if ($gap -ge -$early -and $gap -le $MaxGapSeconds) { [PSCustomObject]@{ File = $f; Request = $r; Gap = [Math]::Abs($gap) } }
    }
})
$perFile = @{}; $perRequest = @{}
foreach ($p in $pairs) {
    $perFile[$p.File.Path] = 1 + $perFile[$p.File.Path]
    $key = "$($p.Request.Log)|$($p.Request.Line)"; $perRequest[$key] = 1 + $perRequest[$key]
}
$fileIps = @{}      # IPs whose requests fit a file that has no request ID
foreach ($g in @($pairs | Group-Object { $_.File.Path })) { $fileIps[$g.Name] = @($g.Group | ForEach-Object { $_.Request.SourceIP } | Where-Object { $_ } | Select-Object -Unique) }
foreach ($p in @($pairs | Sort-Object Gap, { $_.File.Time }, { $_.Request.Line })) {
    if ($p.File.Request -or $p.Request.Used) { continue }
    $p.File.Request = $p.Request
    $p.Request.Used = $true
    $single = $perFile[$p.File.Path] -eq 1 -and $perRequest["$($p.Request.Log)|$($p.Request.Line)"] -eq 1
    $p.File.Match = if ($single) { 'Probable' } else { 'Ambiguous' }
}

# ---------- 4. Output ----------
# A compiled page runs again each time the same request is sent, also by another IP.
$pageOf = @{}
foreach ($f in $injected) { if ($f.Match -eq 'Exact' -and $f.Request.Id) { $pageOf[$f.Request.Id] = $f } }
$repeats = @($requests | Where-Object { -not $_.Used -and -not $_.Refused -and $_.Id -and $_.Time -and $_.Status -match '^[25]' -and $pageOf.ContainsKey($_.Id) } | ForEach-Object {
    $f = $pageOf[$_.Id]; [PSCustomObject]@{ Path = $f.Path; Time = $f.Time; Payload = $f.Payload; Match = 'Repeat'; Request = $_ }
})
$timeline = @(@($injected) + $repeats | ForEach-Object {
    $r = $_.Request; $info = Get-PayloadInfo $_.Payload
    $fileUtc = $_.Time.AddSeconds($offset)
    [PSCustomObject][ordered]@{
        EventTimeUtc = Format-Utc $(if ($r -and $r.Time) { $r.Time } else { $fileUtc })
        Action = $info.Action; Details = ConvertTo-SafeText $info.Details; Match = $_.Match
        SourceIP = $r.SourceIP; Status = $r.Status; Method = $r.Method
        CompiledTimeUtc = Format-Utc $fileUtc; IisTimeUtc = Format-Utc $r.Time; RequestId = $r.Id
        URI = ConvertTo-SafeText $r.URI; UserAgent = ConvertTo-SafeText $r.UserAgent; ExtraLogFields = ConvertTo-SafeText $r.Extra
        Capabilities = $info.Capabilities; Files = ConvertTo-SafeText $info.Files; Payload = ConvertTo-SafeText ($_.Payload -replace '\s*[\r\n\u0085\u2028\u2029]+\s*', ' | ')
        CompiledFile = $_.Path; IisLog = $r.Log; IisLine = $r.Line
    }
} | Sort-Object EventTimeUtc, IisLog, IisLine, CompiledTimeUtc)

$matchedIds = @{}
foreach ($r in $requests) { if ($r.Used -and $r.Id) { $matchedIds[$r.Id] = $true } }
$unmatched = @($requests | Where-Object { -not $_.Used } | Sort-Object Time, Log, Line | ForEach-Object {
    [PSCustomObject][ordered]@{
        TimeUtc = Format-Utc $_.Time; Level = $(if ($_.Score -ge 5) { 'Attack' } else { 'Suspicious' })
        Note = $(if ($_.Refused) { 'Refused by HTTP.sys, never reached ASP.NET' } elseif ($_.Id -and $matchedIds.ContainsKey($_.Id)) { 'Repeat of a matched request' } else { 'No .compiled file found' })
        SourceIP = $_.SourceIP; Status = $_.Status; Method = $_.Method; RequestId = $_.Id; Signs = $_.Signs
        URI = ConvertTo-SafeText $_.URI; UserAgent = ConvertTo-SafeText $_.UserAgent; ExtraLogFields = ConvertTo-SafeText $_.Extra
        IisLog = $_.Log; IisLine = $_.Line
    }
})
$allFiles = @($files | Sort-Object Time | ForEach-Object {
    [PSCustomObject][ordered]@{ FileTimeUtc = Format-Utc $_.Time.AddSeconds($offset); Injected = $_.Suspicious; Match = $_.Match; CompiledFile = $_.Path; SHA256 = $_.SHA256 }
})

$byMatch = @('Exact', 'Probable', 'Ambiguous', 'None', 'Repeat') | ForEach-Object { $m = $_; "$m $(@($timeline | Where-Object { $_.Match -eq $m }).Count)" }
$times   = @(@($timeline | ForEach-Object { $_.EventTimeUtc }) + @($unmatched | Where-Object { $_.Level -eq 'Attack' } | ForEach-Object { $_.TimeUtc }) | Where-Object { $_ } | Sort-Object)
$ips     = @($requests | Where-Object { $_.SourceIP -and ($_.Used -or $_.Score -ge 5) } | Group-Object SourceIP | Sort-Object Count -Descending | ForEach-Object { "$($_.Name) ($($_.Count))" })
$badIps  = @($requests | Where-Object { $_.SourceIP -and ($_.Used -or $_.Score -ge 5) } | ForEach-Object { $_.SourceIP } | Select-Object -Unique)
$utc     = [Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal'
$attackers = @{}      # one entry per IP that sent an attack request
foreach ($r in $requests) {
    if (-not $r.SourceIP -or -not ($r.Used -or $r.Score -ge 5)) { continue }
    $a = $attackers[$r.SourceIP]
    if (-not $a) { $a = [PSCustomObject]@{ IP = $r.SourceIP; First = $null; Last = $null; Requests = New-Object 'Collections.Generic.List[object]'; Rows = @(); Roots = @(); Result = ''; Rank = 0 }; $attackers[$r.SourceIP] = $a }
    $a.Requests.Add($r)
    if ($r.Time) {
        if ($null -eq $a.First -or $r.Time -lt $a.First) { $a.First = $r.Time }
        if ($null -eq $a.Last -or $r.Time -gt $a.Last) { $a.Last = $r.Time }
    }
}
if (@($requests | Where-Object { ($_.Used -or $_.Score -ge 5) -and $_.Extra -match '(?i)Forwarded|X-Real-IP|Client-IP' }).Count) { Add-Warning 'IIS also logged a forwarded address (see ExtraLogFields). SourceIP may be a proxy that hides several attackers. A forwarded address can be faked.' }

# When did each attacker IP first appear in IIS, normal-looking requests included?
$firstSeen = @{}
if ($badIps.Count) {
    $reAnyIp = New-Object regex ('(?:^| )(?:' + (($badIps | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')(?: |$)'), 'Compiled'
    foreach ($log in $logs) {
        $reader = $null
        try {
            $stream = New-Object IO.FileStream ($log.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite, Delete')
            $reader = New-Object IO.StreamReader ($stream, [Text.Encoding]::UTF8)
            $n = 0; $cols = @()
            while ($null -ne ($line = $reader.ReadLine())) {
                $n++
                if ($line.StartsWith('#Fields:')) { $cols = @($line.Substring(8).Trim() -split ' +'); continue }
                if ($line.StartsWith('#') -or -not $reAnyIp.IsMatch($line)) { continue }
                $v = $line.Split(' '); $ipAt = [array]::IndexOf($cols, 'c-ip'); $dateAt = [array]::IndexOf($cols, 'date'); $timeAt = [array]::IndexOf($cols, 'time')
                if ($ipAt -lt 0 -or $dateAt -lt 0 -or $timeAt -lt 0 -or $v.Count -ne $cols.Count -or $badIps -notcontains $v[$ipAt]) { continue }
                $stamp = "$($v[$dateAt]) $($v[$timeAt])"; $ip = $v[$ipAt]
                if (-not $firstSeen.ContainsKey($ip)) { $firstSeen[$ip] = [PSCustomObject]@{ Time = $stamp; Log = $log.Name; Line = $n; Total = 0; Before = 0 } }
                $first = $firstSeen[$ip]; $first.Total++
                if ($attackers[$ip].First -and $stamp -lt (Format-Utc $attackers[$ip].First)) { $first.Before++ }
                if ($stamp -lt $first.Time) { $first.Time = $stamp; $first.Log = $log.Name; $first.Line = $n }
            }
        } catch { Add-Warning "Could not look for the attacker IP in $($log.Name): $($_.Exception.Message)" }
        finally { if ($reader) { $reader.Dispose() } }
    }
}

$n = 0
$webRows = @($timeline | ForEach-Object {
    $n++
    [PSCustomObject]@{
        Row = $_; Time = [datetime]::ParseExact($_.EventTimeUtc, 'yyyy-MM-dd HH:mm:ss', $inv, $utc); N = $n; Step = "w$n"; Root = $null; WasRead = $false; Sure = $false
        IPs = @(if ($_.Match -eq 'Ambiguous' -and $fileIps[$_.CompiledFile]) { $fileIps[$_.CompiledFile] } elseif ($_.SourceIP) { $_.SourceIP })
        Files = @($_.Files -split ', ' | Where-Object { $_ } | ForEach-Object { ($_ -split '[\\/]')[-1] })
        Program = $(if ($_.Action -eq 'COMMAND' -and $_.Details -match '^Runs (?!a program)([^,]+)') { ($Matches[1] -split '[\\/]')[-1] -replace '(?i)\.exe$', '' } else { '' })
    }
})

# Time windows: only of IPs whose attack worked or may have worked. Others are noise.
foreach ($a in $attackers.Values) {
    $a.Rows = @($webRows | Where-Object { $_.IPs -contains $a.IP })
    $a.Rank = if (@($a.Rows | Where-Object { $_.IPs.Count -eq 1 }).Count) { 4 } elseif ($a.Rows.Count) { 3 } elseif (@($a.Requests | Where-Object { $_.Status -match '^2' }).Count) { 2 } else { 1 }
    $a.Result = @('', 'Tried only', 'May have worked', 'Code may have run (other IPs fit too)', 'Code ran')[$a.Rank]
}
$windows = @($attackers.Values | Where-Object { $_.Rank -ge 2 -and $_.First } | ForEach-Object { [PSCustomObject]@{ IP = $_.IP; First = $_.First; Last = $_.Last } })
$noIp = @($webRows | Where-Object { -not $_.IPs.Count } | Sort-Object Time)
if ($noIp.Count) { $windows += [PSCustomObject]@{ IP = ''; First = $noIp[0].Time; Last = $noIp[-1].Time } }
$ignored = @($attackers.Values | Where-Object { $_.Rank -eq 1 })
if (-not $windows.Count) { $ignored = @(); $windows = @($attackers.Values | Where-Object { $_.First } | ForEach-Object { [PSCustomObject]@{ IP = $_.IP; First = $_.First; Last = $_.Last } }) }
$windows = @($windows | Sort-Object First, IP)
$windowBefore = if ($EventScan -eq 'Aggressive') { 60 } else { 2 }      # minutes
$windowAfter  = if ($EventScan -eq 'Aggressive') { 360 } else { 10 }

# Whose window is this? An IP that was sending requests at that time comes before one that had stopped.
function Get-WindowOwner([datetime]$Time) {
    $hit = @($windows | Where-Object { $Time -ge $_.First.AddSeconds(-5) -and $Time -le $_.Last.AddSeconds(5) })
    if (-not $hit.Count) { $hit = @($windows | Where-Object { $Time -gt $_.Last -and $Time -le $_.Last.AddMinutes($windowAfter) }) }
    [PSCustomObject]@{ Covered = $hit.Count -gt 0; IPs = @($hit | ForEach-Object { $_.IP } | Where-Object { $_ }) }
}
function Test-InScan([datetime]$Time, [double]$Slack = 0) {
    foreach ($scan in $scans) { if ($Time -ge $scan.From.AddSeconds(-$Slack) -and $Time -le $scan.To.AddSeconds($Slack)) { return $true } }
    $false
}
function Get-NamedIps([string]$Text) { if ($reIps) { [regex]::Matches($Text, $reIps) | ForEach-Object { $_.Groups[2].Value } | Select-Object -Unique } }
function Join-Ips($List) { @($List | Select-Object -Unique | Sort-Object) -join ', ' }

# ---------- 5. Event logs (optional) ----------
function Read-EventXml([string]$Path, [string]$XPath, [switch]$One, [switch]$Newest) {
    if ([IO.Path]::GetExtension($Path) -eq '.xml') {        # Event Viewer "Save as XML"
        # Read as a stream of XML fragments, not as one document: Event Viewer saves <Events> with a root, but
        # "wevtutil qe /f:xml" writes <Event> elements one after another with no root, and a log can be cut off.
        # No DTD, no external resolver, a size limit, and no DOM of the whole file. Events read before a problem are kept.
        # Then apply the same query, -One and -Newest as for an .evtx file, so an .xml log behaves like the log it was saved from.
        $name = [IO.Path]::GetFileName($Path)
        $settings = New-Object Xml.XmlReaderSettings
        $settings.ConformanceLevel = [Xml.ConformanceLevel]::Fragment
        $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit
        $settings.XmlResolver = $null
        $settings.MaxCharactersInDocument = 268435456      # 256 MB: reading stops there (the events before it are kept)
        $channel = if ($XPath -match "Channel='([^']*)'") { $Matches[1] } else { '' }
        $ids = @([regex]::Matches($XPath, 'EventID\s*=\s*(\d+)') | ForEach-Object { [int]$_.Groups[1].Value })
        $ranges = @([regex]::Matches($XPath, "SystemTime\s*>=\s*'([^']+)'\s+and\s+@SystemTime\s*<=\s*'([^']+)'") | ForEach-Object {
            $from = [datetime]::MinValue; $to = [datetime]::MinValue
            $ok = [datetime]::TryParse($_.Groups[1].Value, $inv, [Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal', [ref]$from) -and
                  [datetime]::TryParse($_.Groups[2].Value, $inv, [Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal', [ref]$to)
            if ($ok) { [PSCustomObject]@{ From = $from; To = $to } }
        })
        $out = New-Object 'Collections.Generic.List[object]'
        $seen = 0; $reader = $null; $failure = $null
        try {
            $reader = [Xml.XmlReader]::Create($Path, $settings)
            $more = $reader.Read()
            while ($more) {
                if ($reader.NodeType -ne [Xml.XmlNodeType]::Element -or $reader.LocalName -ne 'Event') { $more = $reader.Read(); continue }
                # ReadSubtree stops at the end of this Event. ReadOuterXml on the main reader would already read the next node,
                # and damage right after an event (cut-off, DTD) would lose this complete event too.
                $sub = $reader.ReadSubtree(); [void]$sub.Read(); $xml = $sub.ReadOuterXml(); $sub.Dispose()
                $seen++
                if ($channel -and $xml -notmatch ('<Channel>' + [regex]::Escape($channel) + '</Channel>')) { continue }
                if ($ids.Count) {
                    $id = if ($xml -match '<EventID[^>]*>(\d+)<') { [int]$Matches[1] } else { 0 }
                    if ($ids -notcontains $id) { continue }
                }
                $time = [datetime]::MinValue; $okTime = $false
                if ($ranges.Count -or $Newest) {
                    $okTime = ($xml -match 'SystemTime=[''"]([^''"]+)') -and [datetime]::TryParse($Matches[1], $inv, [Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal', [ref]$time)
                    if (-not $okTime) { $time = [datetime]::MinValue }
                }
                if ($ranges.Count -and -not ($okTime -and @($ranges | Where-Object { $time -ge $_.From -and $time -le $_.To }).Count)) { continue }
                if ($Newest) { $out.Add([PSCustomObject]@{ Xml = $xml; Time = $time }) }
                else { $xml; if ($One) { break } }       # in file order: pass on at once, stop after the first for -One
            }
        } catch [Xml.XmlException] { $failure = $_.Exception }
        finally { if ($reader) { $reader.Dispose() } }
        if ($failure) {
            # A DTD is refused (security): when nothing could be read before it, say so clearly instead of showing the .NET error.
            $head = ''
            if (-not $seen) { try { $fs = [IO.File]::OpenRead($Path); try { $buf = New-Object byte[] 65536; $n = $fs.Read($buf, 0, $buf.Length); $head = [Text.Encoding]::ASCII.GetString($buf, 0, $n) -replace "`0", '' } finally { $fs.Dispose() } } catch { } }
            if (-not $seen -and ($head -match '<!DOCTYPE' -or $failure.Message -match 'DTD')) { throw "$name contains a DTD and was not read (refused for security, a DTD can expand entities or load files)." }
            $why = ($failure.Message -replace '\s+', ' ').Trim()
            $key = "$Path|$seen"
            if (-not $script:xmlWarned) { $script:xmlWarned = @{} }
            if (-not $script:xmlWarned.ContainsKey($key)) {      # a log is read several times: say it once
                $script:xmlWarned[$key] = $true
                Add-Warning "$name is damaged or cut off, or too large: $seen event(s) were read before the problem and kept, the rest was not read ($why)"
            }
        }
        if ($Newest) {
            $sorted = @($out | Sort-Object Time -Descending)
            if ($One) { $sorted = @($sorted | Select-Object -First 1) }
            foreach ($e in $sorted) { $e.Xml }
        }
        return
    }
    $reader = $null
    try {
        $query = New-Object Diagnostics.Eventing.Reader.EventLogQuery ($Path, [Diagnostics.Eventing.Reader.PathType]::FilePath, $XPath)
        $query.ReverseDirection = [bool]$Newest
        $reader = New-Object Diagnostics.Eventing.Reader.EventLogReader ($query)
        while ($null -ne ($e = $reader.ReadEvent())) {
            try { $e.ToXml() } finally { $e.Dispose() }
            if ($One) { break }
        }
    } finally { if ($reader) { $reader.Dispose() } }
}

# A log copied while in use is a problem in two ways. Windows can show it as empty without any error, and Windows
# CHANGES the file when it opens it (the header, sometimes even the events). So every log is first checked here with
# plain file reading. If anything is wrong, its records go to a new, valid temporary log and only that is opened.
$evtxCode = @'
using System; using System.Collections.Generic; using System.IO;
public class NemesisEvtx {
    const int Size = 65536;
    class Chunk { public long At; public long First, Last, Time; public int LastAt, End; }
    static readonly uint[] table = MakeTable();
    static uint[] MakeTable() { var t = new uint[256]; for (uint i = 0; i < 256; i++) { uint c = i; for (int k = 0; k < 8; k++) c = (c & 1) != 0 ? 0xEDB88320 ^ (c >> 1) : c >> 1; t[i] = c; } return t; }
    static uint Crc(uint c, byte[] b, int from, int to) { for (int i = from; i < to; i++) c = table[(c ^ b[i]) & 255] ^ (c >> 8); return c; }
    static uint HeadCrc(byte[] b) { return ~Crc(Crc(0xFFFFFFFF, b, 0, 120), b, 128, 512); }
    static bool Is(byte[] b, string s) { for (int i = 0; i < s.Length; i++) if (b[i] != s[i]) return false; return true; }
    static void Put(byte[] b, int at, long v, int n) { for (int i = 0; i < n; i++) b[at + i] = (byte)(v >> (8 * i)); }
    static int Fill(Stream s, byte[] b) { int n = 0, k; Array.Clear(b, 0, b.Length); while (n < b.Length && (k = s.Read(b, n, b.Length - n)) > 0) n += k; return n; }
    static Stream Open(string p) { return new FileStream(p, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 20); }

    public long Records, FirstId, LastId, Skipped, Leftover;
    public bool InUse { get { return (head[120] & 1) != 0; } }
    public string Problems = "";
    string path; byte[] head = new byte[4096]; List<Chunk> chunks = new List<Chunk>();

    // Follows the records from the start of a chunk. The chunk's own header is not trusted.
    static Chunk Walk(byte[] b, int have, long at) {
        var c = new Chunk { At = at, End = 512 };
        while (c.End + 28 <= have && BitConverter.ToUInt32(b, c.End) == 0x00002A2A) {
            long size = BitConverter.ToUInt32(b, c.End + 4), id = BitConverter.ToInt64(b, c.End + 8);
            if (size < 28 || c.End + size > have || BitConverter.ToUInt32(b, c.End + (int)size - 4) != size) break;
            if (c.LastAt > 0 && id != c.Last + 1) break;      // left over from before the chunk was reused
            if (c.LastAt == 0) { c.First = id; c.Time = BitConverter.ToInt64(b, c.End + 16); }
            c.Last = id; c.LastAt = c.End; c.End += (int)size;
        }
        return c.LastAt > 0 ? c : null;
    }

    public NemesisEvtx(string file) {
        path = file; var b = new byte[Size]; int badSums = 0, badHeads = 0;
        using (var s = Open(file)) {
            Fill(s, head);
            if (!Is(head, "ElfFile")) Problems += ", the file header is missing";
            else if (BitConverter.ToUInt32(head, 124) != ~Crc(0xFFFFFFFF, head, 0, 120)) Problems += ", the file header checksum is wrong";
            for (long at = 4096; ; at += Size) {
                int have = Fill(s, b); if (have < 512) break;
                var c = Walk(b, have, at); if (c == null) continue;
                // Unused space can hold old records, even of other logs. If the log was closed properly and the block
                // header is valid, the end it gives is right. In a log copied while in use it is often out of date.
                long end = BitConverter.ToUInt32(b, 48);
                if (!InUse && end >= 512 && end < c.End && Is(b, "ElfChnk") && BitConverter.ToUInt32(b, 124) == HeadCrc(b)) {
                    long all = c.Last - c.First + 1;
                    c = Walk(b, (int)end, at);
                    Leftover += c == null ? all : all - (c.Last - c.First + 1);
                    if (c == null) continue;
                }
                chunks.Add(c);
                if (!Is(b, "ElfChnk") || BitConverter.ToUInt32(b, 48) != c.End || BitConverter.ToUInt32(b, 124) != HeadCrc(b)) badHeads++;
                else if (BitConverter.ToUInt32(b, 52) != ~Crc(0xFFFFFFFF, b, 512, c.End)) badSums++;
            }
        }
        // In record order, as a full log continues at the start of the file. If two blocks overlap, the newer one wins.
        chunks.Sort((x, y) => x.First != y.First ? x.First.CompareTo(y.First) : x.Time.CompareTo(y.Time));
        for (int i = 1; i < chunks.Count; ) {
            if (chunks[i].First > chunks[i - 1].Last) { i++; continue; }
            int old = chunks[i].Time >= chunks[i - 1].Time ? i - 1 : i;
            Skipped += chunks[old].Last - chunks[old].First + 1; chunks.RemoveAt(old); if (i > 1) i--;
        }
        foreach (var c in chunks) Records += c.Last - c.First + 1;
        if (Records == 0) return;
        FirstId = chunks[0].First; LastId = chunks[chunks.Count - 1].Last;
        if (Is(head, "ElfFile")) {
            int said = BitConverter.ToUInt16(head, 42);
            if ((head[120] & 1) != 0) Problems += ", it was copied while in use";
            if (said < chunks.Count) Problems += ", the header lists " + said + " block(s) but " + chunks.Count + " hold events";
            if (BitConverter.ToInt64(head, 24) != LastId + 1) Problems += ", the header is older than the last event";
        }
        if (badHeads > 0) Problems += ", " + badHeads + " block header(s) are out of date";
        if (badSums > 0) Problems += ", " + badSums + " block checksum(s) are wrong";
        if (Problems != "") Problems = Problems.Substring(2);
    }

    public void Rebuild(string to) {
        var b = new byte[Size]; var h = new byte[4096];
        Put(h, 0, 0x00656C6946666C45, 8); Put(h, 16, chunks.Count - 1, 8); Put(h, 24, LastId + 1, 8); Put(h, 32, 128, 4);
        bool ok = Is(head, "ElfFile") && BitConverter.ToUInt16(head, 38) == 3;
        Put(h, 36, ok ? BitConverter.ToUInt16(head, 36) : 1, 2); Put(h, 38, 3, 2); Put(h, 40, 4096, 2); Put(h, 42, chunks.Count, 2);
        Put(h, 124, ~Crc(0xFFFFFFFF, h, 0, 120), 4);
        long n = 1;
        using (var s = Open(path)) using (var o = new FileStream(to, FileMode.CreateNew, FileAccess.Write)) {
            o.Write(h, 0, h.Length);
            foreach (var c in chunks) {
                s.Position = c.At; Fill(s, b);
                long count = c.Last - c.First + 1;
                Put(b, 0, 0x006B6E6843666C45, 8); Put(b, 8, n, 8); Put(b, 16, n + count - 1, 8); Put(b, 24, c.First, 8); Put(b, 32, c.Last, 8);
                Put(b, 40, 128, 4); Put(b, 44, c.LastAt, 4); Put(b, 48, c.End, 4); Put(b, 52, ~Crc(0xFFFFFFFF, b, 512, c.End), 4);
                Put(b, 124, HeadCrc(b), 4);
                o.Write(b, 0, b.Length); n += count;
            }
        }
    }
}
'@

function ConvertFrom-EventXml([string]$Xml, [string]$File) {
    $time = [datetime]::MinValue
    if ($Xml -match 'SystemTime=[''"]([^''"]+)') {
        [void][datetime]::TryParse(($Matches[1] -replace '(\.\d{7})\d+', '$1'), $inv, [Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal', [ref]$time)
    }
    [PSCustomObject]@{
        Time     = $time
        Id       = $(if ($Xml -match '<EventID[^>]*>(\d+)<') { [int]$Matches[1] } else { 0 })
        Channel  = $(if ($Xml -match '<Channel>([^<]*)<') { $Matches[1] } else { '' })
        Computer = $(if ($Xml -match '<Computer>([^<]*)<') { $Matches[1] } else { '' })
        Record   = $(if ($Xml -match '<EventRecordID>(\d+)<') { [long]$Matches[1] } else { 0 })
        File     = $File; Xml = $Xml; Twin = $null; Sort = $time
    }
}

function Get-EventFields([string]$Xml) {
    $h = [ordered]@{}
    # Event XML is evidence, so it is parsed without a DTD, without an external resolver and with a size limit.
    $settings = New-Object Xml.XmlReaderSettings
    $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    $settings.MaxCharactersInDocument = 8388608       # 8 MB is far above any real event record
    $doc = New-Object Xml.XmlDocument
    $doc.XmlResolver = $null
    $reader = [Xml.XmlReader]::Create((New-Object IO.StringReader $Xml), $settings)
    try { $doc.Load($reader) } finally { $reader.Dispose() }
    $n = 0
    foreach ($node in $doc.SelectNodes("//*[local-name()='EventData' or local-name()='UserData']//*[not(*)]")) {
        $n++
        $name = $node.GetAttribute('Name')
        if (-not $name) { $name = if ($node.LocalName -eq 'Data') { "Data$n" } else { $node.LocalName } }
        $h[$name] = $node.InnerText
    }
    $h
}

# The readable form of any -EncodedCommand in a command line.
function Get-DecodedCommand([string]$Command) {
    if ($Command -notmatch '(?i)\s[-/]e[a-z]*\s+["'']?([A-Za-z0-9+/]{16,}={0,2})') { return '' }
    try { $t = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($Matches[1])) } catch { return '' }
    if ($t -match '^[\x09\x0a\x0d\x20-\x7e]+$') { $t } else { '' }
}

# --- SHA1 of files, looked up by path without the drive letter
function Get-PathKey([string]$File) { ($File -replace '^(\\\?\?\\)?([A-Za-z]:|\\Device\\[^\\]+)', '').ToLower() }
function Add-ByPath($Table, [string]$File, $What) { $k = Get-PathKey $File; if (-not $Table.ContainsKey($k)) { $Table[$k] = New-Object 'Collections.Generic.List[object]' }; $Table[$k].Add($What) }

# The hash must belong to this version of the file: seen after it was written (From) and before it was written again or deleted (To).
function Get-FileSha1([string[]]$File, $From, $To, $Size, [bool]$Rewritten) {
    $other = ''
    foreach ($table in $sysmonSeen, $amcacheSeen) {
        $hits = @(foreach ($x in $File) { $k = Get-PathKey $x; if ($table.ContainsKey($k)) { $table[$k] } })
        $hits = @($hits | Where-Object { ($null -eq $From -or ($_.Time -and $_.Time -ge $From.AddSeconds(-2))) -and ($null -eq $To -or ($_.Time -and $_.Time -le $To.AddSeconds(2))) } | Sort-Object Time)
        $good = @($hits | Where-Object { $_.SHA1 })
        if (-not $good.Count) { if ($hits.Count -and $hits[0].Other) { $other = $hits[0].Other }; continue }
        $one = $good[0]
        if ($table -eq $sysmonSeen) { return [PSCustomObject]@{ SHA1 = $one.SHA1; Source = "Sysmon event $($one.Id) at $(Format-Utc $one.Time)" } }
        $doubt = @(if ($Size -and $one.Size -and "$Size" -ne "$($one.Size)") { 'its size differs from the file on disk, so it is another version' } elseif ($Rewritten) { 'the file was written more than once, so it can be another version' }
            if ([long]"0$($one.Size)" -gt 31457280) { 'only of the first 30 MB, as the file is larger' })
        return [PSCustomObject]@{ SHA1 = $one.SHA1; Source = "Amcache$(if ($one.Time) { ", entry of $(Format-Utc $one.Time)" })$(if ($doubt.Count) { ": $($doubt -join '; ')" })" }
    }
    [PSCustomObject]@{ SHA1 = ''; Source = $(if ($other) { "Sysmon logged no SHA1, only $other" } else { 'Not recorded' }) }
}

function Get-OneLine([string]$Text) { ($Text -replace '\s+', ' ').Trim() }
function Get-Short([string]$Text, [int]$Max) { if ($Text.Length -gt $Max) { $Text.Substring(0, $Max) + ' ... [cut, see Host_Events]' } else { $Text } }
function Test-Within([string]$Part, [string]$Whole) { $Part -and $Whole -match ('(?i)(?<![\w.\\])' + [regex]::Escape($Part) + '(?![\w.])') }

$programTypes = 'exe dll sys ps1 psm1 bat cmd com vbs vbe js jse wsf hta aspx ashx asmx ascx asax asa asp svc soap cshtml vbhtml php jsp scr cpl ocx msi lnk zip 7z rar cab iso kirbi dmp config'
$programFile = '(?i)\.(' + ($programTypes -replace ' ', '|') + ')$'
$sysmonSeen = @{}; $hashOfEvent = @{}; $amcacheSeen = @{}; $writeTimes = @{}      # SHA1 by path, and when the file was written
$hostRows = New-Object 'Collections.Generic.List[object]'      # host events that go into the timeline
$found = New-Object 'Collections.Generic.List[object]'         # every finding, to tie to an IP
$roots = New-Object 'Collections.Generic.List[object]'         # processes the web server started directly
$leftOut = @(); $between = @()
$dismStarts = @{}      # folders of DISM, with the time it started there
$infoOf = @{}; $startsOf = @{}      # what is known about each event, and process starts by process ID
$hostEvents = @()
$reIps = $null
if ($EventLogPath -and -not $windows.Count) { Add-Warning 'Event logs skipped: no attack time was found to search around.' }
elseif ($EventLogPath) {
    $aggressive = $EventScan -eq 'Aggressive'
    $scans = New-Object 'Collections.Generic.List[object]'      # the windows with their margins, joined where they overlap
    foreach ($w in $windows) {
        $start = $w.First.AddMinutes(-$windowBefore); $end = $w.Last.AddMinutes($windowAfter)
        if ($scans.Count -and $start -le $scans[$scans.Count - 1].To) { if ($end -gt $scans[$scans.Count - 1].To) { $scans[$scans.Count - 1].To = $end } }
        else { $scans.Add([PSCustomObject]@{ From = $start; To = $end }) }
    }
    $from = $scans[0].From; $to = $scans[$scans.Count - 1].To
    $attackFrom = $windows[0].First; $attackTo = @($windows | Sort-Object Last)[-1].Last
    if ($ignored.Count) { $notes.Add("$($ignored.Count) IP(s) only tried and failed, so event logs were not searched around their requests: $(Join-Ips @($ignored | Select-Object -First 10 | ForEach-Object { $_.IP }))$(if ($ignored.Count -gt 10) { ', ...' }). See the Attackers file.") }
    Show-Step "[*] Reading event logs ($EventScan), $(Format-Utc $from) to $(Format-Utc $to) UTC..." -ForegroundColor Cyan

    $names   = @($timeline | ForEach-Object { $_.Files -split ', ' } | Where-Object { $_ } | ForEach-Object { ($_ -split '[\\/]')[-1] } | Where-Object { $_.Length -ge 5 } | Select-Object -Unique)
    $reNames = if ($names.Count) { '(?i)(?<!\w)(' + (($names | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')(?!\w)' } else { $null }
    $reIps   = if ($badIps.Count) { '(?i)(?<![\w.:])(::ffff:)?(' + (($badIps | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')(?![\w.:]*\w)' } else { $null }

    $logFiles = @(Get-ChildItem -LiteralPath $EventLogPath -Recurse -Force -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in '.evtx', '.xml' } | Where-Object { -not ($NoSysmon -and $_.BaseName -match 'Sysmon') } | Sort-Object FullName)
    $security = @($logFiles | Where-Object { $_.BaseName -eq 'Security' })
    $sysmon   = @($logFiles | Where-Object { $_.BaseName -match 'Sysmon' })
    if (-not $security.Count) { Add-Warning 'No Security event log found.' }
    if (-not $sysmon.Count -and -not $NoSysmon) { Add-Warning 'No Sysmon log found, so file and network events will be limited.' }

    $emptyLogs = @(); $readFrom = @{}; $repaired = @(); $onlyChannel = @{}
    $canRepair = $true
    if (-not ('NemesisEvtx' -as [type])) {
        try { Add-Type -TypeDefinition $evtxCode } catch { $canRepair = $false; Add-Warning "Damaged event logs cannot be repaired on this computer: $($_.Exception.Message)" }
    }
    foreach ($log in ($logFiles | Where-Object { $_.Extension -eq '.evtx' })) {
        $isKey = $log.BaseName -eq 'Security' -or $log.BaseName -match 'Sysmon'
        if (-not ($aggressive -or $isKey -or $log.BaseName -eq 'System')) { continue }
        $copy = Join-Path ([IO.Path]::GetTempPath()) "nh_$([guid]::NewGuid().ToString('N')).evtx"
        try {
            $old = $null; $problem = $null; $raw = $null; $source = ''
            if ($canRepair) { $raw = New-Object NemesisEvtx ($log.FullName) }
            $source = $log.FullName
            if (-not $raw) { [IO.File]::Copy($log.FullName, $copy); [IO.File]::SetAttributes($copy, 'Normal'); $source = $copy }
            elseif ($raw.Records -and $raw.Problems) { $raw.Rebuild($copy); $source = $copy }
            elseif (-not $raw.Records -and $raw.InUse) { $source = '' }
            $readFrom[$log.FullName] = $source
            if ($source) { try { $old = Read-EventXml $source '*' -One | ForEach-Object { (ConvertFrom-EventXml $_ '').Time } } catch { $problem = $_ } }
            $leftover = if ($raw) { $raw.Leftover } else { 0 }
            if ($old -and $raw.Problems) {
                # A repaired log can contain old blocks of another log: keep only the events of its own channel.
                $channel = $log.BaseName -replace '%4', '/'
                $own = Read-EventXml $source "*[System[Channel='$($channel -replace "'", '')']]" -One
                if (-not $own -and $log.BaseName -ne 'Security') { $channel = Read-EventXml $source '*' -One -Newest | ForEach-Object { (ConvertFrom-EventXml $_ '').Channel }; $own = Read-EventXml $source "*[System[Channel='$channel']]" -One }
                $onlyChannel[$log.FullName] = $channel
                if ($own) { $old = (ConvertFrom-EventXml $own '').Time }
                else { $old = $null; $leftover = $raw.Records; $readFrom[$log.FullName] = ''; [IO.File]::Delete($copy) }
            }
            if ($raw -and $raw.Records -and $leftover -ne $raw.Records) {
                if (-not $old) {
                    if ($isKey) { $emptyLogs += $log.BaseName }
                    Add-Warning "$($log.Name) holds $($raw.Records) events (records $($raw.FirstId) to $($raw.LastId)), but Windows cannot read them$(if ($raw.Problems) { ", even after a repair. Found: $($raw.Problems)" }). Read it with EvtxECmd."
                    $readFrom[$log.FullName] = ''; if ([IO.File]::Exists($copy)) { [IO.File]::Delete($copy) }
                    continue
                }
                if ($raw.Problems) {
                    if ($isKey) { $notes.Add("$($log.Name) was repaired in a temporary copy: $($raw.Problems). $($raw.Records) events read, records $($raw.FirstId) to $($raw.LastId).") }
                    else { $repaired += $log.Name }
                }
                if ($raw.Skipped) { Add-Warning "$($log.Name): $($raw.Skipped) older event(s) have the same record numbers as newer ones and were left out." }
            }
            if (-not $isKey) { continue }      # problems with other logs are reported when they are read
            if (-not $old -and $problem) { throw $problem }
            if (-not $old) { $emptyLogs += $log.BaseName; Add-Warning "$($log.Name) is empty$(if ($leftover) { ", but its unused space holds $leftover leftover event record(s). They are not used, as they can be old or come from another log" } elseif ($raw) { ': there is no event record anywhere in the file' }). It may have been wiped, or not collected properly. Compare with any LOG CLEARED findings."; continue }
            # Does it cover the attack? If not, "nothing found" proves nothing.
            $new = Read-EventXml $source $(if ($onlyChannel[$log.FullName]) { "*[System[Channel='$($onlyChannel[$log.FullName])']]" } else { '*' }) -One -Newest | ForEach-Object { (ConvertFrom-EventXml $_ '').Time }
            $notes.Add("$($log.Name) covers $(Format-Utc $old) to $(Format-Utc $new)")
            if ($old -ge $attackFrom.AddSeconds(1) -or $new -lt $attackTo) { Add-Warning "$($log.Name) does not cover the whole attack. Missing events prove nothing." }
        } catch { $readFrom[$log.FullName] = ''; if ([IO.File]::Exists($copy)) { [IO.File]::Delete($copy) }; Add-Warning "Could not open $($log.Name): $($_.Exception.Message)" }
    }
    if ($repaired.Count) { $notes.Add("$($repaired.Count) other log(s) were copied while in use or damaged, and were also read from repaired temporary copies: $(@($repaired | Select-Object -First 8) -join ', ')$(if ($repaired.Count -gt 8) { ', ...' })") }

    # Windows limits the length of a query. With many windows the whole span is read, and filtered below.
    $spans = if ($scans.Count -le 5) { $scans } else { [PSCustomObject]@{ From = $from; To = $to } }
    $range = '(' + (@($spans | ForEach-Object { "TimeCreated[@SystemTime>='$($_.From.ToString('yyyy-MM-ddTHH:mm:ss.fffZ', $inv))' and @SystemTime<='$($_.To.ToString('yyyy-MM-ddTHH:mm:ss.fffZ', $inv))']" }) -join ' or ') + ')'
    $cleared = { param($e) ($e.Channel -eq 'Security' -and $e.Id -eq 1102) -or ($e.Channel -eq 'System' -and $e.Id -eq 104) }
    $jobs = @()
    foreach ($log in $logFiles) {
        $isSec = $log.BaseName -eq 'Security'; $isSysmon = $log.BaseName -match 'Sysmon'
        if ($aggressive)   { $jobs += , @($log, "*[System[$range]]") }
        elseif ($isSec)    { $jobs += , @($log, "*[System[(EventID=4688) and $range]]") }
        elseif ($isSysmon) { $jobs += , @($log, "*[System[(EventID=1 or EventID=3 or EventID=11) and $range]]") }
        # Log clearing matters at any time.
        if ($isSec)                         { $jobs += , @($log, '*[System[(EventID=1102)]]') }
        elseif ($log.BaseName -eq 'System') { $jobs += , @($log, '*[System[(EventID=104)]]') }
    }

    # Keep process starts (for the process tree) and anything that could match a rule.
    $seen = New-Object 'Collections.Generic.HashSet[string]'
    $events = New-Object 'Collections.Generic.List[object]'
    $foreign = @{}
    foreach ($job in $jobs) {
        $log = $job[0]
        $source = if ($log.Extension -eq '.xml') { $log.FullName } else { $readFrom[$log.FullName] }
        if (-not $source) { continue }      # empty, or already reported
        try {
            Read-EventXml $source $job[1] | ForEach-Object {
                $e = ConvertFrom-EventXml $_ $log.FullName
                if ($onlyChannel[$log.FullName] -and $e.Channel -ne $onlyChannel[$log.FullName]) { $foreign[$log.Name]++; return }
                $isCleared = & $cleared $e
                if (-not $isCleared -and -not (Test-InScan $e.Time)) { return }
                if (-not $aggressive -and -not $isCleared -and -not (($e.Channel -eq 'Security' -and $e.Id -eq 4688) -or ($e.Channel -like '*Sysmon*' -and $e.Id -in 1, 3, 11))) { return }
                if ($seen.Add("$($e.File)|$($e.Channel)|$($e.Record)|$($e.Time.Ticks)")) { $events.Add($e) }
            }
        } catch { Add-Warning "Could not finish reading $($log.Name): $($_.Exception.Message)" }
    }
    foreach ($copy in @($readFrom.Values | Where-Object { $_ -and (Split-Path $_ -Leaf) -match '^nh_[0-9a-f]{32}\.evtx$' })) { try { [IO.File]::Delete($copy) } catch { Add-Warning "Could not delete the temporary copy $copy" } }
    foreach ($name in $foreign.Keys) { Add-Warning "${name}: $($foreign[$name]) event(s) left over from another log were not used." }
    Show-Step "[+] $($events.Count) events in range"

    # The same process start is often in both Sysmon and Security. Pair them, and handle the Sysmon one first (it has more detail).
    $sysmonStarts = @{}
    foreach ($e in $events) {
        if ($e.Id -eq 1 -and $e.Channel -like '*Sysmon*' -and $e.Xml -match '<Data Name=[''"]ProcessId[''"]>(\d+)<') {
            $pidKey = "$($e.Computer)|$($Matches[1])"
            if (-not $sysmonStarts.ContainsKey($pidKey)) { $sysmonStarts[$pidKey] = New-Object 'Collections.Generic.List[object]' }
            $sysmonStarts[$pidKey].Add($e)
        }
    }
    foreach ($e in $events) {
        if ($e.Id -eq 4688 -and $e.Channel -eq 'Security' -and $e.Xml -match '<Data Name=[''"]NewProcessId[''"]>0x([0-9a-fA-F]+)<') {
            $pidKey = "$($e.Computer)|$([Convert]::ToInt64($Matches[1], 16))"
            if (-not $sysmonStarts.ContainsKey($pidKey)) { continue }
            $leaf = if ($e.Xml -match '<Data Name=[''"]NewProcessName[''"]>([^<]+)<') { ($Matches[1] -split '\\')[-1] } else { '' }
            $e.Twin = $sysmonStarts[$pidKey] | Where-Object { [Math]::Abs(($_.Time - $e.Time).TotalSeconds) -le 2 -and $_.Xml -match ('(?i)<Data Name=[''"]Image[''"]>[^<]*\\' + [regex]::Escape($leaf) + '<') } | Select-Object -First 1
            if ($e.Twin -and $e.Twin.Time -ge $e.Time) { $e.Sort = $e.Twin.Time.AddTicks(1) }
        }
    }

    $accountIds = @{ 4697 = 'Service installed'; 4698 = 'Scheduled task created'; 4702 = 'Scheduled task changed'; 4720 = 'User created'; 4722 = 'User enabled'; 4724 = 'Password reset'; 4728 = 'Added to a group'; 4732 = 'Added to a group'; 4756 = 'Added to a group' }
    $rootOf = @{}; $rootOfPid = @{}; $helperIds = @{}
    $webPids = @{}; $userOf = @{}; $commandOf = @{}; $lastStart = @{}; $shown = New-Object 'Collections.Generic.List[object]'
    $fromWeb = @{}; $unreadable = 0; $count4688 = 0; $withCommand = 0
    $hostEvents = @(foreach ($e in @($events | Sort-Object Sort, File, Record)) {
        $isSysmon = $e.Channel -like '*Sysmon*'
        $isStart  = ($isSysmon -and $e.Id -eq 1) -or ($e.Channel -eq 'Security' -and $e.Id -eq 4688)
        $process = ''; $parent = ''; $user = ''; $command = ''; $isWeb = $false; $root = $null; $isHelper = $false; $isDismHelper = $false; $guid = ''
        try { $f = Get-EventFields $e.Xml } catch { $unreadable++; $f = [ordered]@{ Unparsed = $e.Xml } }

        if ($isSysmon) {
            $hashText = "$($f['Hashes'])$($f['Hash'])"
            if ($hashText -match '=[0-9A-Fa-f]{32}') {
                $about = if ($e.Id -eq 1) { $f['Image'] } elseif ($e.Id -in 6, 7) { $f['ImageLoaded'] } else { "$($f['TargetFilename'])" -replace '(?<=^[A-Za-z]:[^:]*):.*$' }
                $sha1 = if ($hashText -match '(?i)\bSHA1=([0-9a-f]{40})') { $Matches[1].ToLower() } else { '' }
                $seenHash = [PSCustomObject]@{ Time = $e.Time; SHA1 = $sha1; Other = $(if (-not $sha1) { Get-Short $hashText 200 }); Id = $e.Id }
                $hashOfEvent["$($e.Computer)|$($e.Id)|$($e.Record)"] = $seenHash
                if ($about) { Add-ByPath $sysmonSeen $about $seenHash }
            }
            if ($e.Id -eq 11 -and $f['TargetFilename']) { Add-ByPath $writeTimes $f['TargetFilename'] $e.Time }
        }

        if ($isStart) {
            $command = "$($f['CommandLine'])"
            if ($isSysmon) {
                $process = "$($f['Image'])"; $parent = "$($f['ParentImage'])"; $user = "$($f['User'])"
                if ($f['LogonId'] -eq '0x3e7') { $user = 'NT AUTHORITY\SYSTEM' }      # the name differs by Windows language
                $key = "$($e.Computer)|$($f['ProcessGuid'])"; $parentKey = "$($e.Computer)|$($f['ParentProcessGuid'])"
            } else {
                $count4688++; if ($command) { $withCommand++ }
                $process = "$($f['NewProcessName'])"; $parent = "$($f['ParentProcessName'])"; $user = "$($f['SubjectDomainName'])\$($f['SubjectUserName'])"
                if ($f['TargetUserName'] -and $f['TargetUserName'] -ne '-') { $user = "$($f['TargetDomainName'])\$($f['TargetUserName'])" }
                if ($user -match '\$$' -and $(if ($user -like "*\$($f['TargetUserName'])") { $f['TargetLogonId'] } else { $f['SubjectLogonId'] }) -in '0x3e7', '0x0', $null -and $f['SubjectLogonId'] -eq '0x3e7') { $user = 'NT AUTHORITY\SYSTEM' }
                if ($f['TargetLogonId'] -eq '0x3e7') { $user = 'NT AUTHORITY\SYSTEM' }
                $key = "$($e.Computer)|$($f['NewProcessId'])"; $parentKey = "$($e.Computer)|$($f['ProcessId'])"
            }
            if (Test-WebServer $process) { $isWeb = $false; $fromWeb[$key] = $true }      # children of the web server count
            else { $isWeb = (Test-WebServer $parent) -or $fromWeb[$parentKey] -eq $true; $fromWeb[$key] = $isWeb }
            $isHelper = Test-Helper $process $parent $command; $isDismHelper = Test-DismHost $process $parent $command
            if ($isDismHelper) { $dismStarts[($process -replace '^[A-Za-z]:' -replace '\\[^\\]+$').ToLower()] = $e.Time }
            $userOf[$key] = $user; $commandOf[$key] = $command
            $newPid = "$(if ($isSysmon) { $f['ProcessId'] } else { $f['NewProcessId'] })"
            if ($newPid -match '^0x') { $newPid = "$([Convert]::ToInt64($newPid, 16))" }
            $pidKey = "$($e.Computer)|$newPid"
            $twin = if ($e.Twin) { $infoOf["$($e.Twin.Computer)|$($e.Twin.Id)|$($e.Twin.Record)"] }
            if ($twin) { $isWeb = $twin.IsWeb; $root = $twin.Root; $user = $twin.User; $fromWeb[$key] = $isWeb -or (Test-WebServer $process); $userOf[$key] = $user }
            $webPids[$pidKey] = $isWeb

            # Which command started this? The top one is tied to the web request that fits its start time.
            if ($isWeb -and -not $twin) {
                if (-not (Test-WebServer $parent)) { $root = $rootOf[$parentKey] }
                if (-not $root -and -not $isHelper) {
                    $name = ($process -split '\\')[-1] -replace '(?i)\.exe$', ''
                    # Which request, and so which IP, is decided below, when all commands are known.
                    $root = [PSCustomObject]@{ Time = $e.Time; Line = Get-OneLine $command; Event = $e; Request = $null; Fit = 0; Step = "h$($roots.Count)"; Program = $name; IPs = @(); Basis = ''; Rows = @(); Readers = @(); IsSystem = $false }
                    $roots.Add($root)
                }
            }
            $rootOf[$key] = $root; $rootOfPid[$pidKey] = $root; $helperIds[$key] = $isHelper
        } elseif ($isSysmon) {
            $process = "$($f['Image'])"; $user = "$($f['User'])"; $guid = "$($f['ProcessGuid'])"
            if ($e.Id -in 8, 10) {      # one process acting on another: use the one doing it
                $process = "$($f['SourceImage'])"; $user = "$($f['SourceUser'])"
                $guid = if ($f['SourceProcessGuid']) { "$($f['SourceProcessGuid'])" } else { "$($f['SourceProcessGUID'])" }
            }
            $isWeb = -not (Test-WebServer $process) -and $fromWeb["$($e.Computer)|$guid"] -eq $true
            if ($isWeb) { $root = $rootOf["$($e.Computer)|$guid"] }
            if ($e.Id -eq 5) { $webPids["$($e.Computer)|$($f['ProcessId'])"] = $false }
        } elseif ($e.Channel -like '*PowerShell*') {
            $command = "$($f['ScriptBlockText'])"
            # The event header holds the ID of the PowerShell process, which ties the script to the web server.
            if ($e.Id -in 4100, 4104 -and $e.Xml -match '<Execution ProcessID=[''"](\d+)') {
                $pidKey = "$($e.Computer)|$($Matches[1])"
                $isWeb = $webPids[$pidKey] -eq $true
                if ($isWeb) { $root = $rootOfPid[$pidKey] }
            }
        }
        if ($isStart -and $isWeb -and $root -and $user -match '\\SYSTEM$') { $root.IsSystem = $true }
        if ($isStart -or $root) {
            $eventKey = "$($e.Computer)|$($e.Id)|$($e.Record)"
            $info = [PSCustomObject]@{ Key = $eventKey; Time = $e.Time; Event = $e; Process = $process; Command = $command; User = $user; Parent = $parent; IsWeb = $isWeb; Root = $root; IsStart = $isStart; TwinKey = $(if ($isStart -and $twin) { $twin.Key } else { '' }) }
            $infoOf[$eventKey] = $info
            if ($isStart) {
                if (-not $startsOf.ContainsKey($pidKey)) { $startsOf[$pidKey] = New-Object 'Collections.Generic.List[object]' }
                $startsOf[$pidKey].Add($info)
            }
        }

        $text = @($f.Keys | ForEach-Object { "$_=$($f[$_])" }) -join '; '
        $ha = ''      # the command of a PowerShell 400 start: may be the only trace of a download cradle
        if ($e.Channel -eq 'Windows PowerShell' -and $e.Id -eq 400) { foreach ($v in $f.Values) { if ("$v" -match '(?m)^\s*HostApplication=(.+?)\s*$') { $ha = $Matches[1]; break } } }
        $hits = @()      # strongest first
        $file = if ($reNames -and $text -match $reNames) { $Matches[1] } else { '' }
        if (& $cleared $e) { $hits += , @('High', 'LOG CLEARED') }
        if ($isWeb -and $(if ($isStart) { $isHelper } else { $helperIds["$($e.Computer)|$guid"] })) { $hits += , @('Low', 'WEB HELPER PROCESS') }
        elseif ($isWeb -and $isStart) { $hits += , @('High', 'WEB COMMAND') }
        elseif ($isWeb) { $hits += , @('High', 'WEB COMMAND ACTIVITY') }
        if ($file) { $hits += , @('High', 'KNOWN OUTPUT FILE') }
        if ($e.Channel -eq 'Application' -and $e.Id -in 1309, 1310 -and $e.Xml -match '(?i)WinSxS|aspnet_webadmin|Shared[\s+]+Sub') { $hits += , @('Medium', 'ASP.NET ERROR ON ATTACK PAGE') }
        if ($reIps -and $text -match $reIps) { $hits += , @('Medium', 'ATTACKER IP') }
        if ($aggressive) {
            if ($e.Channel -eq 'Security' -and $accountIds.ContainsKey($e.Id)) { $hits += , @('Medium', $accountIds[$e.Id].ToUpper()) }
            if ($e.Channel -eq 'System' -and $e.Id -eq 7045) { $hits += , @('Medium', 'SERVICE INSTALLED') }
            if ($e.Channel -like '*Windows Defender*' -and ($e.Id -in 1116, 1117, 5001 -or ($e.Id -eq 5007 -and $text -match '(?i)\\Exclusions\\|\\Real-Time Protection\\|Disable'))) { $hits += , @('Medium', 'DEFENDER') }
            if ($e.Channel -in 'Application', 'System' -and $e.Xml -match '(?i)w3wp|ASP\.NET|Provider Name=[''"](Microsoft-Windows-)?(WAS|W3SVC|IIS)') { $hits += , @('Low', 'WEB SERVER EVENT') }
            if ($ha -and $ha -match '(?i)(?<![\w-])(iex|Invoke-Expression)(?![\w-])' -and $ha -match '(?i)(?<![\w-])(irm|iwr|Invoke-RestMethod|Invoke-WebRequest)(?![\w-])|DownloadString|Net\.WebClient' -and $ha -match '(?i)https?://') { $hits += , @('Medium', 'POWERSHELL DOWNLOAD CRADLE') }
            if ($e.Channel -like '*PowerShell*' -and $e.Id -in 400, 800, 4103, 4104) { $hits += , @('Low', 'POWERSHELL') }
        }
        if ($isStart -and -not $isWeb -and $process -match '\\(cmd|powershell|pwsh)\.exe$') { $hits += , @('Low', 'SHELL, NOT FROM WEB SERVER') }
        if (-not $hits.Count) { continue }
        $best = @(@('High', 'Medium', 'Low') | ForEach-Object { $level = $_; $hits | Where-Object { $_[0] -eq $level } | ForEach-Object { , $_ } })[0]

        # Timeline row: one per action. Anything skipped here is still in Host_Events.
        $action = ''; $details = ''; $leaf = ($process -split '\\')[-1]; $line = Get-OneLine $command
        if ($best[0] -eq 'Low') { }
        elseif ($isStart) {
            $parentCommand = if ($f['ParentCommandLine']) { "$($f['ParentCommandLine'])" } else { "$($commandOf[$parentKey])" }
            $parentUser = if ($userOf[$parentKey]) { "$($userOf[$parentKey])" } else { "$($f['ParentUser'])" }
            $startKey = "$process|$($line -replace '%%', '%')"; $last = $lastStart[$startKey]      # the same start in Security and Sysmon
            $isCopy = $twin -or ($last -and $last.Channel -ne $e.Channel -and [Math]::Abs(($e.Time - $last.Time).TotalSeconds) -le 2)
            $lastStart[$startKey] = $e
            # Hidden only if the line says which program it is. "whoami" that starts C:\Temp\whoami.exe is shown.
            $isRepeat = $user -eq $parentUser -and (Test-Within $line (Get-OneLine $parentCommand)) -and ($process -match ($winDir + '(?:System32|SysWOW64)\\') -or $line.IndexOf($process, [StringComparison]::OrdinalIgnoreCase) -ge 0)
            $isPart = ($process -match ($winDir + 'System32\\chcp\.com$') -and $line -match '(?i)^"?([a-z]:\\Windows\\System32\\)?chcp(\.com)?"?\s+\d+$') -or
                ($process -match ($winDir + 'System32\\net1\.exe$') -and $parent -match ($winDir + 'System32\\net\.exe$')) -or ($isHelper -and $process -match '\\conhost\.exe$')
            if (-not $isCopy -and -not $isRepeat -and -not $isDismHelper -and -not $isPart) {
                $action = if ($isWeb -and $user -match '\\SYSTEM$' -and $parentUser -and $parentUser -notmatch '\\SYSTEM$') { 'HOST COMMAND, RAISED TO SYSTEM' } else { 'HOST COMMAND' }
                $decoded = Get-OneLine (Get-DecodedCommand $command)
                $details = (Get-Short $(if ($line) { $line } else { "$process (command line not logged)" }) 2000) + $(if ($decoded) { "  [decoded: $(Get-Short $decoded 2000)]" })
                $shown.Add(@($e.Time, $line)); if ($decoded) { $shown.Add(@($e.Time, $decoded)) }
            }
        }
        elseif ($e.Channel -like '*PowerShell*') {
            $recent = @($shown | Where-Object { ($e.Time - $_[0]).TotalSeconds -le 120 })
            if ($e.Id -eq 4100) {
                $problem = Get-OneLine (("$($f['Payload'])" -replace '(?s)^.*?Error Message = ', '') -replace '(?s)Fully Qualified Error ID.*$', '')
                if ($problem -and -not @($recent | Where-Object { $_[1] -eq $problem }).Count) { $action = 'POWERSHELL ERROR'; $details = Get-Short $problem 500; $shown.Add(@($e.Time, $problem)) }
            }
            elseif ($e.Id -eq 400 -and $best[1] -eq 'POWERSHELL DOWNLOAD CRADLE') {
                $line = Get-OneLine $ha
                if (-not @($recent | Where-Object { Test-Within $line $_[1] }).Count) {
                    $action = 'HOST COMMAND'; $process = ($line -split '\s+')[0]; $command = $ha; $details = Get-Short $line 2000
                    $shown.Add(@($e.Time, $line))
                }
            }
            elseif ($e.Id -eq 4104 -and "$($f['MessageNumber'])" -in '', '1') {
                $isBuiltIn = Test-BuiltInScript $command "$($f['Path'])"
                if ($line -and -not $isBuiltIn -and -not @($recent | Where-Object { Test-Within $line $_[1] }).Count) {
                    $action = 'HOST SCRIPT'
                    $details = $(if ($line -match 'func_get_proc_address' -and $line -match 'func_get_delegate_type') { '[Looks like a Cobalt Strike loader] ' }) + $(if ([int]"0$($f['MessageTotal'])" -gt 1) { "[$($f['MessageTotal']) parts] " }) + (Get-Short $line 300)
                }
                $shown.Add(@($e.Time, $line))
            }
        }
        elseif ($isSysmon -and $e.Id -eq 3) {
            if (-not ((Test-WebServer $process) -or $process -eq 'System') -or $f['Initiated'] -eq 'true') { $action = 'HOST NETWORK'; $details = "$leaf : $($f['SourceIp']):$($f['SourcePort']) -> $($f['DestinationIp']):$($f['DestinationPort'])" }
        }
        elseif ($isSysmon -and $e.Id -eq 11) {
            $known = $file -and "$($f['TargetFilename'])" -notmatch $programFile -and @($shown | Where-Object { $_[1].IndexOf($file, [StringComparison]::OrdinalIgnoreCase) -ge 0 }).Count      # already in a command's "> file"
            if (-not $known -and -not (Get-NormalFile $f['TargetFilename'])) { $action = 'HOST FILE CREATED'; $details = "$leaf : $($f['TargetFilename'])" }
        }
        elseif ($isSysmon) {
            if ($e.Id -in 2, 8, 13, 15, 22, 23, 25, 26) { $action = "HOST EVENT (Sysmon $($e.Id))"; $details = "$leaf : $(Get-Short (@('TargetObject', 'Details', 'QueryName', 'QueryResults', 'TargetFilename', 'TargetImage', 'Type' | Where-Object { $f[$_] } | ForEach-Object { "$_=$($f[$_])" }) -join '; ') 500)" }
        }
        elseif ($best[1] -eq 'LOG CLEARED') {
            $action = 'LOG CLEARED'; if (-not $user) { $user = "$($f['SubjectDomainName'])\$($f['SubjectUserName'])" }
            $details = "Log: $(if ($f['Channel']) { $f['Channel'] } else { $e.Channel })"
        }
        else { $action = $best[1]; $details = "Event $($e.Id): $(Get-Short (Get-OneLine $text) 500)" }
        $hostRow = $null
        if ($action) { $hostRow = [PSCustomObject]@{ Time = $e.Time; Action = $action; Details = $details; User = $user; Process = $process; Link = $null; LinkedTo = ''; By = ''; IPs = @(); Basis = ''; Event = $e; Target = $(if ($isSysmon -and $f['TargetFilename']) { "$($f['TargetFilename'])" } elseif ($action -match '^HOST (COMMAND|NETWORK)') { $process } else { '' }); Finding = $best[1]; IsWeb = $isWeb; Root = $root; Full = $(if ($action -match '^HOST (COMMAND|SCRIPT)') { $command } else { '' }); Alerts = New-Object 'Collections.Generic.List[string]' }; $hostRows.Add($hostRow) }

        $out = [PSCustomObject][ordered]@{
            TimeUtc = $e.Time.ToString('yyyy-MM-dd HH:mm:ss.fff', $inv); AttackerIPs = ''; IPCount = ''; Strength = $best[0]; Finding = $best[1]
            Process = ConvertTo-SafeText $process; CommandLine = ConvertTo-SafeText $command; User = ConvertTo-SafeText $user; ParentProcess = ConvertTo-SafeText $parent
            LinkedTo = ''; LinkedBy = ''; SecondsAfterLinked = ''; RequestId = ''; IPBasis = ''
            AllFindings = @($hits | ForEach-Object { $_[1] }) -join ', '
            Channel = $e.Channel; EventId = $e.Id; RecordId = $e.Record; Computer = $e.Computer
            Data = ConvertTo-SafeText $(if ($text.Length -gt 30000) { $text.Substring(0, 30000) + ' [cut, see the event]' } else { $text }); EventLog = $e.File
        }
        $found.Add([PSCustomObject]@{ Out = $out; Row = $hostRow; Event = $e; File = $file; IsWeb = $isWeb; Root = $root; Named = @(Get-NamedIps $text) })
        $out
    })

    # Which request started each command? Proof first: the IP that read the command's output file. Then time.
    # A request starts one command, so once a pair is certain, that request is not offered to other commands.
    $commandRows = @($webRows | Where-Object { $_.Row.Action -eq 'COMMAND' }); $readRows = @($webRows | Where-Object { $_.Row.Action -eq 'FILE READ' })
    $writers = @{}
    foreach ($root in $roots) {
        $root.Rows = @($commandRows | Where-Object {
            $gap = ($_.Time - $root.Time).TotalSeconds
            $gap -le 5 -and $gap -ge $(if ($_.Row.IisTimeUtc) { -2 } else { -5 }) -and (-not $_.Program -or $_.Program -eq $root.Program)
        })
        if (-not $reNames) { continue }
        foreach ($name in @([regex]::Matches($root.Line, $reNames) | ForEach-Object { $_.Groups[1].Value.ToLower() } | Select-Object -Unique)) {
            if (-not $writers.ContainsKey($name)) { $writers[$name] = New-Object 'Collections.Generic.List[object]' }
            $writers[$name].Add($root)
        }
    }
    foreach ($name in $writers.Keys) {
        for ($i = 0; $i -lt $writers[$name].Count; $i++) {      # a name can be used again: a read belongs to the last command before it
            $root = $writers[$name][$i]; $until = if ($i + 1 -lt $writers[$name].Count) { $writers[$name][$i + 1].Time } else { [datetime]::MaxValue }
            $root.Readers += @($readRows | Where-Object { $_.Files -contains $name -and $_.Time -ge $root.Time.AddSeconds(-1) -and $_.Time -lt $until } | ForEach-Object { $_.IPs })
        }
    }
    foreach ($root in $roots) {
        $root.Readers = @($root.Readers | Select-Object -Unique)
        $own = @($root.Rows | Where-Object { @($_.IPs | Where-Object { $root.Readers -contains $_ }).Count })
        if ($own.Count) { $root.Rows = $own; $root.Basis = 'Output file read by this IP' }
    }
    do {
        $again = $false
        foreach ($root in $roots) {
            if ($root.Request) { continue }
            $free = @($root.Rows | Where-Object { -not $_.Sure })
            if ($free.Count -eq 1) { $free[0].Sure = $true; $root.Request = $free[0]; $root.Fit = 1; $again = $true }
        }
    } while ($again)
    foreach ($root in $roots) {
        $free = @(if ($root.Request) { $root.Request } else { $root.Rows | Where-Object { -not $_.Sure } })
        $keys = @($free | ForEach-Object { if ($_.IPs.Count) { $_.IPs } else { '' } } | Select-Object -Unique)      # '' = a request without an IP
        $root.IPs = @($keys | Where-Object { $_ })
        if ($root.Request -or $keys.Count -eq 1) {
            if (-not $root.Request) { $open = @($free | Where-Object { -not $_.Root }); $root.Fit = $open.Count; if ($open.Count) { $root.Request = $open[0] } }
            if ($root.Request) { $root.Step = $root.Request.Step; $root.Request.Root = $root }
            if ($keys.Count -gt 1) { $root.Basis = "$($keys.Count) IPs fit the request" }
            elseif (-not $root.IPs.Count) { $root.Basis = 'The request has no IP' }
            elseif (-not $root.Basis) { $root.Basis = 'Only this IP fits the time' }
        }
        elseif ($keys.Count) {
            $root.Fit = $free.Count
            $root.Basis = "$($root.IPs.Count) $(if ($root.IPs.Count -gt 1) { 'IPs fit' } else { 'IP fits' }) the time$(if ($keys -contains '') { ', and so does a request without an IP' })"
        }
        $other = @($root.Readers | Where-Object { $root.IPs -notcontains $_ })
        if (-not $other.Count) { }
        elseif (-not $root.IPs.Count) { $root.IPs = $root.Readers; $root.Basis = if ($root.IPs.Count -eq 1) { 'Output file read by this IP' } else { "$($root.IPs.Count) IPs read the output file" } }
        elseif ($root.Basis -notlike 'Output file*') { $root.IPs = @($root.IPs + $other); $root.Basis = 'Sent by one IP, output read by another' }
        if (-not $root.Basis) { $root.IPs = @((Get-WindowOwner $root.Time).IPs); $root.Basis = 'Time window only' }
    }

    # Every finding: whose is it, and which request does it belong to?
    foreach ($x in $found) {
        $e = $x.Event; $root = $x.Root; $link = $null; $linkText = ''; $by = ''
        $near = @(if ($x.File) { $webRows | Where-Object { $_.Files -contains $x.File } })
        if ($root) {
            $ips = @($root.IPs)
            $basis = if ($e -eq $root.Event -or $e.Twin -eq $root.Event -or $root.Basis -eq 'Time window only' -or $ips.Count -ne 1) { $root.Basis } else { 'Started by a command of this IP' }
            if ($ips.Count) { $near = @($near | Where-Object { @($_.IPs | Where-Object { $ips -contains $_ }).Count }) }
        }
        elseif ($near.Count) {
            $close = @($near | Where-Object { [Math]::Abs(($_.Time - $e.Time).TotalSeconds) -le 60 }); if ($close.Count) { $near = $close }
            $ips = @($near | ForEach-Object { $_.IPs } | Select-Object -Unique); $basis = if ($ips.Count -gt 1) { "$($ips.Count) IPs used this file name" } else { 'Output file of this IP' }
        }
        elseif ($x.Named.Count) { $ips = @($x.Named); $basis = if ($ips.Count -gt 1) { "$($ips.Count) IPs named in the event" } else { 'IP named in the event' } }
        else { $ips = @((Get-WindowOwner $e.Time).IPs); $basis = 'Time window only' }

        if ($near.Count) { $link = @($near | Sort-Object { [Math]::Abs(($_.Time - $e.Time).TotalSeconds) }, N)[0]; $by = "File name ($($x.File))" }
        elseif ($root -and $root.Basis -match '^\d+ IPs fit the time') { $linkText = @($root.Rows | ForEach-Object { "$($_.Row.Action) at $($_.Row.EventTimeUtc) ($($_.IPs -join ', '))" }) -join '; '; $by = $root.Basis }
        elseif ($x.IsWeb) {
            $near = @($commandRows | Where-Object { [Math]::Abs(($e.Time - $_.Time).TotalSeconds) -le 10 })
            if ($root -and $ips.Count) { $near = @($near | Where-Object { @($_.IPs | Where-Object { $ips -contains $_ }).Count }) }
            if ($near.Count) { $link = @($near | Sort-Object { [Math]::Abs(($_.Time - $e.Time).TotalSeconds) }, N)[0]; $by = 'Closest time' }
        }
        if ($link) { $linkText = "$($link.Row.Action) at $($link.Row.EventTimeUtc)"; $x.Out.SecondsAfterLinked = [Math]::Round(($e.Time - $link.Time).TotalSeconds, 1); $x.Out.RequestId = $link.Row.RequestId }
        $x.Out.LinkedTo = $linkText; $x.Out.LinkedBy = $by
        if ($ips.Count) { $x.Out.AttackerIPs = Join-Ips $ips; $x.Out.IPCount = $ips.Count; $x.Out.IPBasis = $basis }
        if ($x.Row) { $x.Row.Link = $link; $x.Row.LinkedTo = $linkText; $x.Row.By = $by; $x.Row.IPs = $ips; $x.Row.Basis = $basis }
    }
    if ($unreadable) { Add-Warning "$unreadable event(s) could not be parsed fully. Their raw text was still searched." }
    if ($security.Count -and -not $count4688 -and $emptyLogs -notcontains 'Security') { Add-Warning 'No process creation events (4688) in the time range. Auditing was probably off.' }
    elseif ($count4688 -and -not $withCommand) { Add-Warning 'Security 4688 events have no command lines. Command-line auditing was off.' }

    # The timeline follows the attackers: from the first attack request of each, then whatever came from the web server.
    $startAt = $attackFrom.AddSeconds(-5)
    $isLate = { param($h) $last = @($windows | Where-Object { -not $h.IPs.Count -or $h.IPs -contains $_.IP } | Sort-Object Last)[-1]; $last -and $h.Time -gt $last.Last.AddSeconds(5) }
    $inWindow = { param($h) $h.Link -or ($h.Action -eq 'LOG CLEARED' -and $h.Time -ge $startAt) -or (Get-WindowOwner $h.Time).Covered }
    $keep = @(); $outside = @()
    foreach ($h in $hostRows) { if (& $inWindow $h) { if ($h.IsWeb -or $h.Finding -ne 'KNOWN OUTPUT FILE' -or -not (& $isLate $h)) { $keep += $h } } else { $outside += $h } }
    $hostRows.Clear(); foreach ($h in $keep) { $hostRows.Add($h) }
    $leftOut = @($outside | Where-Object { $_.Time -lt $startAt }); $between = @($outside | Where-Object { $_.Time -ge $startAt })
    if (@($between | Where-Object { $_.IsWeb }).Count) { Add-Warning "$(@($between | Where-Object { $_.IsWeb }).Count) action(s) by programs the web server started are outside every attacker's time window, see Host_Events." }
    $earlyWeb = @($leftOut | Where-Object { $_.IsWeb })
    if ($earlyWeb.Count) { Add-Warning "$($earlyWeb.Count) action(s) by programs the web server started came BEFORE the first attack request (first: $(Format-Utc $earlyWeb[0].Time)). The attack may have started earlier, see Host_Events." }
}

# ---------- 5b. Hayabusa (optional) ----------
# One text for a value from JSON, written like the CSV form: "Name: value | Name: value".
function ConvertTo-FlatText($Value) {
    if ($Value -is [Collections.IDictionary]) { return (@($Value.Keys | ForEach-Object { if ("$_") { "$($_): $(ConvertTo-FlatText $Value[$_])" } else { ConvertTo-FlatText $Value[$_] } }) -join ' | ') }
    if ($Value -is [Collections.IEnumerable] -and $Value -isnot [string]) { return (@($Value | ForEach-Object { ConvertTo-FlatText $_ }) -join ', ') }
    "$Value"
}

function ConvertFrom-JsonText([string]$Text) {
    if ($PSVersionTable.PSVersion.Major -ge 6) { return , (ConvertFrom-Json $Text -AsHashtable -DateKind String) }
    if (-not $script:json) {      # ConvertFrom-Json in 5.1 fails on large files and on names that differ only in case
        Add-Type -AssemblyName System.Web.Extensions
        $script:json = New-Object Web.Script.Serialization.JavaScriptSerializer
        $script:json.MaxJsonLength = [int]::MaxValue
    }
    , $script:json.DeserializeObject($Text)
}

# Reads CSV, JSON (one object after another, or a list) and JSONL. The content decides, not the file name.
function Read-HayabusaFile([string]$Path) {
    $reader = New-Object IO.StreamReader ($Path, [Text.Encoding]::UTF8)
    try {
        while (($c = $reader.Peek()) -ge 0 -and [char]::IsWhiteSpace([char]$c)) { [void]$reader.Read() }
        $start = if ($c -ge 0) { [char]$c } else { '' }
        if ($start -eq '') { return }
        if ($start -eq '<') { throw 'This is an HTML or XML file. Give the CSV, JSON or JSONL results.' }
        if ($start -eq '[') { foreach ($o in (ConvertFrom-JsonText $reader.ReadToEnd())) { $o }; return }
        if ($start -eq '{') {
            $part = New-Object Text.StringBuilder; $bad = 0
            while ($null -ne ($line = $reader.ReadLine())) {
                [void]$part.AppendLine($line)
                if ($line -match '^\}' -or ($line -match '^\{' -and $line.TrimEnd().EndsWith('}'))) {
                    $o = $null
                    try { $o = ConvertFrom-JsonText $part.ToString() } catch { $bad++ }
                    if ($o) { $o }
                    [void]$part.Clear()
                }
            }
            if ($part.ToString().Trim()) { $bad++ }
            if ($bad) { Add-Warning "$bad record(s) in the Hayabusa JSON could not be read. The file may be cut off." }
            return
        }
    } finally { $reader.Dispose() }
    Import-Csv -LiteralPath $Path -Encoding UTF8 | ForEach-Object { $h = @{}; foreach ($p in $_.PSObject.Properties) { $h[$p.Name] = $p.Value }; $h }
}

$alerts = @(); $alertNote = '(skipped)'
if ($HayabusaPath -and $windows.Count) {
    [void][IO.Directory]::CreateDirectory($OutputDir)
    $results = $HayabusaPath; $alertNote = "from $HayabusaPath"
    if ([IO.Path]::GetExtension($HayabusaPath) -eq '.exe') {
        $results = Join-Path $OutputDir 'Hayabusa_Raw.csv'
        $toolDir = Split-Path $HayabusaPath -Parent
        $folder = if ($EventLogPath.Length -gt 3) { $EventLogPath.TrimEnd('\') } else { $EventLogPath }
        Show-Step '[*] Running Hayabusa. This can take a few minutes...' -ForegroundColor Cyan
        $oldPreference = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'      # text on stderr is not a failure
        Push-Location -LiteralPath $OutputDir    # so nothing is written next to the program or the evidence
        try {
            $plain = { param($t) ($t | ForEach-Object { "$_" } | Where-Object { $_ -ne 'System.Management.Automation.RemoteException' } | Out-String) -replace '\x1b\[[0-9;]*m', '' }
            $hayabusaHelp = & $plain (& $HayabusaPath help 2>&1)
            $version = if ($hayabusaHelp -match 'Hayabusa v([\d.]+)') { $Matches[1] } else { 'unknown version' }
            $verb = if ($hayabusaHelp -match 'dfir-timeline') { 'dfir-timeline' } else { 'csv-timeline' }      # renamed in newer versions
            # Options differ between versions, so use only those this one lists.
            $hayabusaHelp = & $plain (& $HayabusaPath help $verb 2>&1)
            $options = @($verb, '-d', $folder)
            foreach ($o in @(@('-r', "$toolDir\rules"), @('-c', "$toolDir\rules\config"), @('-w'), @('-q'), @('-N'), @('-Q'), @('-O'), @('-C'), @('-p', 'verbose'), @('-m', 'medium'),
                    @('--timeline-start', "$(Format-Utc $from) +00:00"), @('--timeline-end', "$(Format-Utc $to.AddSeconds(1)) +00:00"))) {
                if ($hayabusaHelp -cmatch "(?m)^\s+(-\w, )?$($o[0])[, ]") { $options += $o }
            }
            $options += '-o', $results
            $said = & $plain (& $HayabusaPath @options 2>&1)
            $code = $LASTEXITCODE
        } catch { $said = $_.Exception.Message; $code = -1 }
        finally { Pop-Location; $ErrorActionPreference = $oldPreference }
        $alertNote = "Hayabusa $version, medium and above"
        if ($code -ne 0 -or -not (Test-Path -LiteralPath $results)) {
            $alertNote += ' (FAILED)'
            Add-Warning "Hayabusa did not finish (exit code $code), so no alerts were added. It said: $(Get-Short (Get-OneLine $said) 300)"
            $results = ''
        }
    }

    $rows = @()
    if ($results) {
        try {
            $rows = @(Read-HayabusaFile $results | ForEach-Object {
                $a = $_
                [PSCustomObject]@{
                    Timestamp = "$(if ($a['Timestamp']) { $a['Timestamp'] } else { $a['datetime'] })".Trim(); RuleTitle = "$(if ($a['RuleTitle']) { $a['RuleTitle'] } else { $a['message'] })"      # second name: Timesketch profiles
                    Level = "$($a['Level'])".Trim(); Computer = "$($a['Computer'])"; Channel = "$($a['Channel'])"; EventID = "$($a['EventID'])"; RecordID = "$($a['RecordID'])"
                    Details = ConvertTo-FlatText $(if ($a['Details']) { $a['Details'] } else { $a['AllFieldInfo'] }); Extra = ConvertTo-FlatText $a['ExtraFieldInfo']
                    MitreTags = ConvertTo-FlatText $a['MitreTags']; RuleFile = "$($a['RuleFile'])"; EvtxFile = "$($a['EvtxFile'])"
                }
            })
        } catch { Add-Warning "Could not read the Hayabusa results: $($_.Exception.Message)"; $rows = @() }
    }
    $missing = @(if ($rows.Count) { 'Timestamp', 'RuleTitle', 'Level', 'Computer', 'EventID', 'RecordID' | Where-Object { $name = $_; -not @($rows | Where-Object { $_.$name } | Select-Object -First 1).Count } })
    if ($missing.Count) { Add-Warning "The Hayabusa results have no $($missing -join ', '), so they were not used."; $rows = @() }

    # Times like 05-06-2026 are day first (European) or month first (US). The other rows usually show which.
    $short = '^(\d\d)-(\d\d)-(\d{4}) (.+)$'
    $dayFirst = $null
    foreach ($a in $rows) {
        if ($a.Timestamp -notmatch $short) { break }
        if ([int]$Matches[1] -gt 12) { $dayFirst = $true; break }
        if ([int]$Matches[2] -gt 12 -or $Matches[4] -match '[AP]M') { $dayFirst = $false; break }
    }

    $levels = @{ med = 'medium'; medium = 'medium'; high = 'high'; crit = 'critical'; critical = 'critical'; emer = 'critical'; emergency = 'critical' }
    $rowOfEvent = @{}; foreach ($h in $hostRows) { $rowOfEvent["$($h.Event.Computer)|$($h.Event.Id)|$($h.Event.Record)"] = $h }
    $badTime = 0
    $alerts = @(foreach ($a in $rows) {
        $level = $levels[$a.Level]
        if (-not $level) { continue }
        if ($NoSysmon -and "$($a.Channel)" -like '*Sysmon*') { continue }
        $at = [DateTimeOffset]::MinValue; $stamp = $a.Timestamp
        if ($stamp -match $short) {
            if ($null -eq $dayFirst -and $Matches[1] -ne $Matches[2]) { $badTime++; continue }
            $stamp = if ($dayFirst) { "$($Matches[3])-$($Matches[2])-$($Matches[1]) $($Matches[4])" } else { "$($Matches[3])-$($Matches[1])-$($Matches[2]) $($Matches[4])" }
        }
        # A time without Z or an offset could be in any time zone, so it is not trusted.
        if ($stamp -notmatch '(Z|[+-]\d\d:?\d\d)$' -or -not [DateTimeOffset]::TryParse($stamp, $inv, [Globalization.DateTimeStyles]::None, [ref]$at)) { $badTime++; continue }
        $time = $at.UtcDateTime
        if (-not (Test-InScan $time 1)) { continue }

        # Find the event itself, or the same process start in a log that could be read.
        $eventKey = "$($a.Computer)|$($a.EventID)|$($a.RecordID)"
        $info = $infoOf[$eventKey]; $relation = 'Same event'
        if (-not $info -and -not $rowOfEvent[$eventKey] -and $a.EventID -in '1', '4688') {
            $fields = "$($a.Details) | $($a.Extra)"
            $number = if ($fields -match '\bNewProcessId: (0x[0-9a-fA-F]+|\d+)' -or $fields -match '\b(?:PID|ProcessId): (0x[0-9a-fA-F]+|\d+)') { $Matches[1] } else { '' }
            if ($number -match '^0x') { $number = "$([Convert]::ToInt64($number, 16))" }
            $leaf = if ($fields -match '\b(?:Proc|Image|NewProcessName): ([^\r\n\t|]+?\.\w{2,4})(?=\s|$)') { ($Matches[1] -split '\\')[-1] } else { '' }
            if ($number -and $leaf -and $startsOf.ContainsKey("$($a.Computer)|$number")) {
                $info = $startsOf["$($a.Computer)|$number"] | Where-Object { ($_.Process -split '\\')[-1] -eq $leaf -and [Math]::Abs(($_.Time - $time).TotalSeconds) -le 2 } | Sort-Object { [Math]::Abs(($_.Time - $time).Ticks) } | Select-Object -First 1
                if ($info) { $relation = 'Same process, other log' }
            }
        }
        if ($info) {
            if ($relation -eq 'Same event') { $time = $info.Time }
            $eventKey = $info.Key
            if ($info.TwinKey) { $eventKey = $info.TwinKey; $relation = 'Same process, other log' }
        }
        $target = $rowOfEvent[$eventKey]; $root = if ($info) { $info.Root }
        if (-not $target -and $root) {
            # The event is a repeat or background event of a command in the timeline: use the row just before it.
            $relation = 'Caused by this command'
            $chain = @($hostRows | Where-Object { $_.Root -eq $root })
            $target = @($chain | Where-Object { $_.Time -le $time.AddMilliseconds(10) }) | Select-Object -Last 1
            if (-not $target) { $target = $chain | Select-Object -First 1 }
        }
        if ($target) { $label = "[$level] $($a.RuleTitle)"; if (-not $target.Alerts.Contains($label)) { $target.Alerts.Add($label) } }
        elseif (-not (Get-WindowOwner $time).Covered) { $relation = if ($time -lt $startAt) { 'Before the attack' } else { 'Between the attacks' } }
        elseif ($info -and $info.IsWeb -and -not $root) { $relation = 'ASP.NET compiling a page' }      # normal for any new page, the attacker's included
        else { $relation = 'No link found' }
        [PSCustomObject]@{ Time = $time; Level = $level; Target = $target; Relation = $relation; Key = $eventKey; Info = $info; Raw = $a }
    })
    if ($badTime) { Add-Warning "$badTime Hayabusa alert(s) have an unclear time (no time zone, or day and month could be swapped) and were not used. Export with --ISO-8601 (-O)." }
    $unread = @($alerts | Where-Object { $_.Raw.EventID -eq '4688' -and -not $infoOf.ContainsKey("$($_.Raw.Computer)|4688|$($_.Raw.RecordID)") })
    if ($unread.Count -and $emptyLogs -contains 'Security') { Add-Warning "Hayabusa read process starts from the Security log that this script could not read, for example record $($unread[0].Raw.RecordID)$(if ($unread[0].Raw.EvtxFile) { " in $($unread[0].Raw.EvtxFile)" }). So that log was NOT fully wiped. Their alerts are in Hayabusa_Alerts. Read the log with EvtxECmd before concluding anything from missing events." }

    # High and critical alerts the timeline does not cover yet: one row per event, and each rule only once.
    $added = [ordered]@{}
    foreach ($g in @($alerts | Where-Object { $_.Relation -eq 'No link found' -and $_.Level -ne 'medium' } | Group-Object { $_.Raw.RuleTitle })) {
        $first = @($g.Group | Sort-Object Time)[0]; $info = $first.Info
        if (-not $added.Contains($first.Key)) {
            $command = if ($info) { Get-OneLine $info.Command } elseif ($first.Raw.Details -match '\b(?:Cmdline|CommandLine): ([^\r\n\t]+?)(?= (?:\u00a6|\|) \w+: |[\r\n\t]|$)') { Get-OneLine $Matches[1] } else { '' }
            $decoded = Get-OneLine (Get-DecodedCommand $command)
            $named = @(Get-NamedIps "$($first.Raw.Details) $($first.Raw.Extra) $(if ($info) { $info.Event.Xml })")
            $row = [PSCustomObject]@{
                IPs = @(if ($named.Count) { $named } else { (Get-WindowOwner $first.Time).IPs }); Basis = $(if ($named.Count) { 'IP named in the event' } else { 'Time window only' })
                Time = $first.Time; Action = 'HAYABUSA ALERT'; Link = $null; LinkedTo = ''; By = ''; Finding = 'HAYABUSA'; IsWeb = $false; Root = $null; Full = $(if ($info) { $info.Command } else { $command })
                User = $(if ($info) { $info.User } else { '' }); Process = $(if ($info) { $info.Process } else { '' })
                Details = $(if ($command) { (Get-Short $command 1000) + $(if ($decoded) { "  [decoded: $(Get-Short $decoded 1000)]" }) } else { Get-Short (Get-OneLine $first.Raw.Details) 500 }) + $(if ($info -and $info.Parent) { "  [started by $($info.Parent)]" })
                Event = $(if ($info) { $info.Event } else { [PSCustomObject]@{ Id = $first.Raw.EventID; Record = $first.Raw.RecordID; File = $first.Raw.EvtxFile } })
                Alerts = New-Object 'Collections.Generic.List[string]'; Rules = New-Object 'Collections.Generic.List[string]'
            }
            $added[$first.Key] = $row; $hostRows.Add($row)
        }
        $row = $added[$first.Key]
        $row.Alerts.Add("[$($first.Level)] $($first.Raw.RuleTitle)")
        $row.Rules.Add("$($first.Raw.RuleTitle)$(if ($g.Count -gt 1) { " (seen $($g.Count) times, this is the first)" })")
        foreach ($a in $g.Group) { $a.Target = $row }
    }
    foreach ($row in $added.Values) { $row.Details = "$($row.Rules -join '; '). No link to the web server found. $($row.Details)" }
    Show-Step "[+] $($alerts.Count) Hayabusa alerts in range"
}

# ---------- 5c. Steps: request -> command -> request that read the output ----------
foreach ($w in $webRows) {
    if ($w.Row.Action -ne 'FILE READ' -or -not $w.Files.Count) { continue }
    $name = '(?i)(?<!\w)' + [regex]::Escape($w.Files[0]) + '(?!\w)'
    $writer = $roots | Where-Object { $_.Time -lt $w.Time.AddSeconds(1) -and $_.Line -match $name } | Select-Object -Last 1
    if ($writer) { $w.Step = $writer.Step; if ($writer.Request) { $writer.Request.WasRead = $true }; continue }
    $before = @($webRows | Where-Object { $_.N -lt $w.N })
    $same = $before | Where-Object { $_.Row.Action -eq 'FILE READ' -and $_.Files -contains $w.Files[0] -and $_.Row.SourceIP -eq $w.Row.SourceIP } | Select-Object -Last 1
    if ($same) { $w.Step = $same.Step; continue }
    # No event shows who wrote the file: use the last unread command, unless another one is just as likely.
    $open = @($before | Where-Object { $_.Row.Action -eq 'COMMAND' -and -not $_.WasRead -and $_.Row.SourceIP -eq $w.Row.SourceIP -and ($w.Time - $_.Time).TotalSeconds -le 60 -and -not ($_.Root -and $_.Root.Line -match '>') })
    if ($open.Count -and ($open.Count -eq 1 -or ($open[-1].Time - $open[-2].Time).TotalSeconds -gt 10)) { $w.Step = $open[-1].Step; $open[-1].WasRead = $true }
}

# ---------- 5e1. SHA1 from Amcache (optional) ----------
$amcacheNote = '(skipped)'
if ($AmcachePath) {
    try {
        $hiveCsv = $AmcachePath; $amcacheNote = "from $AmcachePath"
        if ($amcacheTool) {
            $hiveCsv = Join-Path $OutputDir 'AmcacheParser'; [void][IO.Directory]::CreateDirectory($hiveCsv)
            Get-ChildItem -LiteralPath $hiveCsv -File -Filter '*_Amcache_*.csv' | Remove-Item -Force      # from an earlier run
            Show-Step '[*] Running AmcacheParser...' -ForegroundColor Cyan
            $arguments = @('-f', $amcacheFile, '-i', '--csv', $hiveCsv)
            $oldPreference = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
            try {
                # Newer versions put temporary files next to the program, unless told otherwise.
                $usage = (& $amcacheTool --help 2>&1 | ForEach-Object { "$_" } | Out-String); if ($usage -match '--temp\b') { $arguments += '--temp', (Join-Path $hiveCsv 'Temp') }
                $said = (& $amcacheTool @arguments 2>&1 | ForEach-Object { "$_" } | Out-String)
                if (-not @(Get-ChildItem -LiteralPath $hiveCsv -File -Filter '*.csv').Count -and $said -match '(?i)transaction log|--nl|dirty') {
                    $said += (& $amcacheTool @arguments --nl 2>&1 | ForEach-Object { "$_" } | Out-String)
                    Add-Warning 'Amcache.hve was in use when it was copied and its log files (Amcache.hve.LOG1 and LOG2) are missing, so the newest entries can be missing.'
                }
            } catch { $said = $_.Exception.Message } finally { $ErrorActionPreference = $oldPreference }
            $amcacheNote = "AmcacheParser $(if ($said -match 'AmcacheParser version ([\d.]+)') { $Matches[1] })".Trim()
            if (-not @(Get-ChildItem -LiteralPath $hiveCsv -File -Filter '*.csv').Count) { $amcacheNote += ' (FAILED)'; Add-Warning "AmcacheParser gave no results, so FileSHA1 comes from Sysmon only. It may need a newer .NET. It said: $(Get-Short (Get-OneLine $said) 300)" }
        }
        $seenEntries = New-Object 'Collections.Generic.HashSet[string]'
        foreach ($c in @(Get-ChildItem -LiteralPath $hiveCsv -File -Filter '*.csv')) {
            $head = "$(Get-Content -LiteralPath $c.FullName -TotalCount 1)"; if ($head -notmatch '\bSHA1\b' -or $head -notmatch '\bFullPath\b') { continue }
            foreach ($line in @(Import-Csv -LiteralPath $c.FullName)) {
                if ("$($line.SHA1)" -notmatch '^(?:0000)?([0-9A-Fa-f]{40})$' -or -not $line.FullPath) { continue }
                $sha1 = $Matches[1].ToLower(); $stamped = [datetime]::MinValue
                $okTime = [datetime]::TryParse("$($line.FileKeyLastWriteTimestamp)", $inv, $utc, [ref]$stamped)
                if ($seenEntries.Add("$($line.FullPath)|$sha1|$($stamped.Ticks)")) { Add-ByPath $amcacheSeen $line.FullPath ([PSCustomObject]@{ Time = $(if ($okTime) { $stamped } else { $null }); SHA1 = $sha1; Size = "$($line.Size)"; Other = ''; Id = '' }) }
            }
        }
        $amcacheNote += "; $($seenEntries.Count) file entries"
    } catch { $amcacheNote += ' (FAILED)'; Add-Warning "Could not read Amcache: $($_.Exception.Message)" }
}

# ---------- 5f. File history from $MFT and $J (optional) ----------
$csvCode = @'
using System; using System.Collections.Generic; using System.IO; using System.Text; using System.Text.RegularExpressions;
// Reads MFTECmd CSV row by row and keeps only the rows that matter. An $MFT can give a million rows.
public class NemesisCsv {
    public long Rows, Kept; public string First = "", Last = ""; public bool BadTime;
    public HashSet<string> Names, Keys, Extensions; public bool KeyHasSequence; public Regex Serviced; public HashSet<string> ServicedKeys = new HashSet<string>(), BornKeys = new HashSet<string>(); public string[] From, To, Want, Times;
    static List<string> Line(StreamReader r, StringBuilder b) {
        int c = r.Read(); if (c < 0) return null;
        var f = new List<string>(40); bool quoted = false; b.Length = 0;
        for (; ; c = r.Read()) {
            if (c < 0) break;
            if (quoted) { if (c == '"') { if (r.Peek() == '"') { b.Append('"'); r.Read(); } else quoted = false; } else b.Append((char)c); }
            else if (c == '"') quoted = true;
            else if (c == ',') { f.Add(b.ToString()); b.Length = 0; }
            else if (c == '\n') break;
            else if (c != '\r') b.Append((char)c);
        }
        f.Add(b.ToString()); return f;
    }
    public static string[] Header(string path) { using (var r = new StreamReader(path, Encoding.UTF8)) { var h = Line(r, new StringBuilder()); return h == null ? new string[0] : h.ToArray(); } }
    static string Get(List<string> f, int i) { return i >= 0 && i < f.Count ? f[i] : ""; }
    public List<string[]> Read(string path) {
        var found = new List<string[]>();
        using (var r = new StreamReader(new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 1 << 20), Encoding.UTF8)) {
            var b = new StringBuilder(); var h = Line(r, b); if (h == null) return found;
            int name = Math.Max(h.IndexOf("FileName"), h.IndexOf("Name")), folder = h.IndexOf("ParentPath"), entry = h.IndexOf("EntryNumber"), seq = h.IndexOf("SequenceNumber"), ext = h.IndexOf("Extension"), why = h.IndexOf("UpdateReasons"), used = h.IndexOf("InUse");
            int[] want = Array.ConvertAll(Want, x => h.IndexOf(x)), times = Array.ConvertAll(Times, x => h.IndexOf(x));
            for (var f = Line(r, b); f != null; f = Line(r, b)) {
                if (f.Count < 5) continue;
                Rows++;
                string t = Get(f, times[0]);
                if (t.Length > 0) {
                    if (t.Length < 19 || t[4] != '-' || t[13] != ':') { BadTime = true; continue; }
                    if (First == "" || string.CompareOrdinal(t, First) < 0) First = t;
                    if (string.CompareOrdinal(t, Last) > 0) Last = t;
                }
                // Windows Update puts its files in WinSxS too, as a second name of the same file. Only Windows itself can write there.
                if (Serviced != null && (used < 0 || Get(f, used) == "True")) {
                    string id = Get(f, entry) + "-" + Get(f, seq);
                    if (Serviced.IsMatch(Get(f, folder))) ServicedKeys.Add(id);
                    if (why >= 0 && Get(f, why).Contains("FileCreate")) BornKeys.Add(id);
                }
                bool keep = Names.Contains(Get(f, name)) || Keys.Contains(KeyHasSequence ? Get(f, entry) + "-" + Get(f, seq) : Get(f, entry));
                if (!keep && Extensions.Contains(Get(f, ext))) {
                    foreach (int i in times) {
                        string at = Get(f, i); if (at.Length == 0) continue;
                        for (int w = 0; w < From.Length && !keep; w++) keep = string.CompareOrdinal(at, From[w]) >= 0 && string.CompareOrdinal(at, To[w]) <= 0;
                    }
                }
                if (keep) { Kept++; found.Add(Array.ConvertAll(want, i => Get(f, i))); }
            }
        }
        return found;
    }
}
'@
$fileHistory = @(); $fileItems = @(); $fileNote = '(skipped)'; $createdBy = @{}
if ($FileSystemPath -and -not $windows.Count) { Add-Warning 'File system skipped: no attack time was found to search around.'; $FileSystemPath = '' }
if ($FileSystemPath) {
    # --- get the two CSV files: already made, or by MFTECmd
    $mftCsv = ''; $usnCsv = ''; $fileNote = "from $FileSystemPath"
    $pickCsv = { param($In)
        foreach ($f in @(Get-ChildItem -LiteralPath $In -File -Filter '*.csv' -ErrorAction SilentlyContinue | Sort-Object Length)) {      # the largest wins
            $h = [NemesisCsv]::Header($f.FullName)
            if ($h -contains 'UpdateReasons' -and $h -contains 'UpdateTimestamp') { $f.FullName + '|J' } elseif ($h -contains 'Created0x10' -and $h -contains 'InUse') { $f.FullName + '|M' }
        }
    }
    try {
        if (-not ('NemesisCsv' -as [type])) { Add-Type -TypeDefinition $csvCode }
        if ($fsTool) {
            $rawDir = Join-Path $OutputDir 'MFTECmd'; [void][IO.Directory]::CreateDirectory($rawDir)
            Get-ChildItem -LiteralPath $rawDir -File -Filter '*_MFTECmd_*' | Remove-Item -Force      # from an earlier run
            Show-Step '[*] Running MFTECmd on $MFT and $J. This can take a few minutes...' -ForegroundColor Cyan
            $arguments = @('-f', $(if ($usnFile) { $usnFile } else { $mftFile })) + @(if ($usnFile -and $mftFile) { '-m'; $mftFile }) + @('--csv', $rawDir)
            $oldPreference = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
            try {
                $said = (& $fsTool @arguments 2>&1 | ForEach-Object { "$_" } | Out-String); $code = $LASTEXITCODE
                $made = @(& $pickCsv $rawDir)
                # A damaged $MFT stops it before it reads $J. $J alone still has the names and times, but no folders.
                if ($mftFile -and $usnFile -and -not @($made | Where-Object { $_ -like '*|J' }).Count) { $said += (& $fsTool -f $usnFile --csv $rawDir 2>&1 | ForEach-Object { "$_" } | Out-String) }
                # Some versions use the $MFT only for the paths, and do not save it.
                if ($mftFile -and $usnFile -and -not @($made | Where-Object { $_ -like '*|M' }).Count) { $said += (& $fsTool -f $mftFile --csv $rawDir 2>&1 | ForEach-Object { "$_" } | Out-String); $code = $LASTEXITCODE }
            } catch { $said = $_.Exception.Message; $code = -1 } finally { $ErrorActionPreference = $oldPreference }
            $fileNote = "MFTECmd $(if ($said -match 'MFTECmd version ([\d.]+)') { $Matches[1] })"
            $FileSystemPath = $rawDir
            # It can end with code 0 even if it could not read a file.
            $trouble = @($said -split '[\r\n]+' | Where-Object { $_ -match '(?i)not an? .*file|\berror\b|exception|could not|unable' }) -join ' '
            if (-not @(& $pickCsv $rawDir).Count) { $fileNote = 'MFTECmd (FAILED)'; Add-Warning "MFTECmd did not finish (exit code $code), so there is no file history. It may need a newer .NET. Or run it elsewhere and give the folder with its CSV files with -FileSystemPath. It said: $(Get-Short (Get-OneLine $said) 300)" }
            elseif ($code -ne 0 -or $trouble -or ($mftFile -and -not @(& $pickCsv $rawDir | Where-Object { $_ -like '*|M' }).Count)) { Add-Warning "MFTECmd had a problem, so the file history can be incomplete. It said: $(Get-Short (Get-OneLine $(if ($trouble) { $trouble } else { $said })) 300)" }
        }
        foreach ($c in @(& $pickCsv $FileSystemPath)) { if ($c -like '*|J') { $usnCsv = $c.Substring(0, $c.Length - 2) } else { $mftCsv = $c.Substring(0, $c.Length - 2) } }
    } catch { Add-Warning "File history failed: $($_.Exception.Message)"; $mftCsv = ''; $usnCsv = '' }
    if (-not $usnCsv -and -not $mftCsv) { $FileSystemPath = '' }
}
if ($FileSystemPath) {
    Show-Step '[*] Following files from the logs through $J and $MFT...' -ForegroundColor Cyan
    # --- every file the logs name, with the IP, time and step of the command or request
    $refs = New-Object 'Collections.Generic.List[object]'
    $fileWords = 'exe|dll|sys|ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|hta|aspx|ashx|asmx|asp|cshtml|php|jsp|txt|log|csv|xml|json|config|dat|bin|tmp|zip|7z|rar|cab|iso|img|msi|lnk|scr|cer|pfx|kirbi|dmp|hiv|save|py|pl|jar|doc|docx|xls|xlsx|pdf|png|jpg|gif|html|htm|css'
    $addRefs = { param($Text, $Time, $Ips, $Basis, $Step, $Label, $IsRead)
        $text = "$Text"; if ($text.Length -gt 20000) { $text = $text.Substring(0, 20000) }
        $seenRef = @{}
        $whole = @([regex]::Matches($text, '(?i)"([a-z]:\\[^"<>|*?\r\n]+)"|(?<![\w"])([a-z]:\\[^\s"''<>|*?,;()]+)') | ForEach-Object { if ($_.Groups[1].Success) { $_.Groups[1].Value } else { $_.Groups[2].Value } })
        foreach ($p in $whole) { $p = $p.TrimEnd('\', '.', ' '); if ($p -match '\\[^\\]+$') { $seenRef[$p.Substring(2).ToLower()] = $true } }
        $rest = [regex]::Replace($text, '(?i)[a-z]:\\[^\s"''<>|*?,;()]+', ' ')
        foreach ($m in [regex]::Matches($rest, "(?i)(?<![\w.-])[\w-][\w.-]*\.(?:$fileWords)(?![\w.])")) { $seenRef[$m.Value.ToLower()] = $true }
        foreach ($k in $seenRef.Keys) { $refs.Add([PSCustomObject]@{ Time = $Time; IPs = @($Ips); Weak = $Basis -eq 'Time window only'; Step = $Step; Path = $(if ($k.Contains('\')) { $k } else { '' }); Name = ($k -split '\\')[-1]; Label = $Label; IsRead = $IsRead }) }
    }
    foreach ($w in $webRows) { if ($w.Row.Files) { & $addRefs ($w.Row.Files -replace ', ', ' ; ') $w.Time $w.IPs 'Request' $w.Step "$($w.Row.Action) at $($w.Row.EventTimeUtc)" ($w.Row.Action -eq 'FILE READ') } }
    foreach ($x in $found) {
        if (-not $x.Root -and -not ($x.Row -and $hostRows.Contains($x.Row))) { continue }
        $o = $x.Out; $step = if ($x.Root) { $x.Root.Step } elseif ($x.Row.Link) { $x.Row.Link.Step } else { '' }
        $text = "$($o.CommandLine) ; $(Get-DecodedCommand $o.CommandLine) ; `"$($o.Process)`""
        if ($o.Data -match '(?:^|; )TargetFilename=([^;]+)') { $text = "`"$($Matches[1].Trim())`"" }
        & $addRefs $text $x.Event.Time @($o.AttackerIPs -split ', ' | Where-Object { $_ }) $o.IPBasis $step "$($o.Finding) at $(Format-Utc $x.Event.Time) (event $($o.EventId), record $($o.RecordId))" $false
    }
    foreach ($h in $hostRows) { if ($h.Action -eq 'HAYABUSA ALERT') { & $addRefs $h.Details $h.Time $h.IPs $h.Basis '' "HAYABUSA ALERT at $(Format-Utc $h.Time)" $false } }
    $refsByName = @{}; foreach ($ref in $refs) { if (-not $refsByName.ContainsKey($ref.Name)) { $refsByName[$ref.Name] = New-Object 'Collections.Generic.List[object]' }; $refsByName[$ref.Name].Add($ref) }

    # --- read the CSV files
    $names = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase); foreach ($k in $refsByName.Keys) { [void]$names.Add($k) }
    $stamp = { param($t) $t.ToString('yyyy-MM-dd HH:mm:ss.fffffff', $inv) }
    $new = { param($Want, $Times, [bool]$KeyHasSequence)
        $c = New-Object NemesisCsv
        $c.Names = $names; $c.Keys = New-Object 'Collections.Generic.HashSet[string]'; $c.KeyHasSequence = $KeyHasSequence; $c.Want = $Want; $c.Times = $Times
        $c.Extensions = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        foreach ($k in $programTypes -split ' ') { [void]$c.Extensions.Add(".$k") }
        $c.Serviced = New-Object regex ('(?i)^\.\\Windows\\WinSxS\\(?:Temp\\(?:InFlight|PendingDeletes|PendingRenames)\\|(?:amd64|x86|wow64|msil|arm64|arm)_)', 'Compiled')
        $c.From = @($windows | ForEach-Object { & $stamp $_.First.AddSeconds(-5) }); $c.To = @($windows | ForEach-Object { & $stamp $_.Last.AddMinutes($windowAfter) })
        $c
    }
    $readTime = { param($s) if ($s.Length -ge 19) { $f = if ($s.Length -gt 19) { [long]($s.Substring(20) + '0000000').Substring(0, 7) } else { 0 }; [datetime]::ParseExact($s.Substring(0, 19), 'yyyy-MM-dd HH:mm:ss', $inv, $utc).AddTicks($f) } }
    $jRows = @(); $mRows = @(); $jReader = $null
    $serviced = New-Object 'Collections.Generic.HashSet[string]'; $updated = New-Object 'Collections.Generic.HashSet[string]'
    # A file of Windows Update stays only if a log names it, or if an old one was written to in place, which updates never do.
    $writtenTo = New-Object 'Collections.Generic.HashSet[string]'
    $wanted = { param($entry, $seq, $name)
        $id = "$entry-$seq"; if (-not $serviced.Contains($id) -or $names.Contains($name) -or $writtenTo.Contains($id)) { return $true }
        [void]$updated.Add($id); $false
    }
    try {
        if ($usnCsv) {
            $want = 'EntryNumber', 'SequenceNumber', 'ParentPath', 'Name', 'UpdateTimestamp', 'UpdateReasons', 'UpdateSequenceNumber'
            $jReader = & $new $want @('UpdateTimestamp') $true; $first = $jReader.Read($usnCsv)
            if ($jReader.BadTime) { Add-Warning 'The $J CSV has an unknown time format. Make it again with MFTECmd, without --dt.' }
            # Once more, for the whole life of those files, also under names they had before or later.
            $again = & $new $want @('UpdateTimestamp') $true; $again.Names = New-Object 'Collections.Generic.HashSet[string]'; $again.Extensions = New-Object 'Collections.Generic.HashSet[string]'; $again.Serviced = $null
            foreach ($k in $jReader.ServicedKeys) { [void]$serviced.Add($k) }
            foreach ($row in $first) { if ($row[5] -match 'DataOverwrite|DataExtend|DataTruncation' -and -not $jReader.BornKeys.Contains("$($row[0])-$($row[1])")) { [void]$writtenTo.Add("$($row[0])-$($row[1])") } }
            $first = @($first | Where-Object { & $wanted $_[0] $_[1] $_[3] })
            foreach ($row in $first) { [void]$again.Keys.Add("$($row[0])-$($row[1])") }
            $jRows = $again.Read($usnCsv)
            if (-not $jReader.Rows) { Add-Warning 'The $J data is empty, so deleted and renamed files cannot be followed.' }
            else { $notes.Add("`$J covers $($jReader.First.Substring(0, [Math]::Min(19, $jReader.First.Length))) to $($jReader.Last.Substring(0, [Math]::Min(19, $jReader.Last.Length))), $($jReader.Rows) records") }
            if ($jReader.First -and $jReader.First -gt (& $stamp $windows[0].First)) { Add-Warning '$J starts after the first attack request, as Windows overwrites old records. Files deleted before that cannot be seen. Files still on disk come from $MFT.' }
        } else { Add-Warning 'No $J data, so deleted and renamed files cannot be followed.' }
        if ($mftCsv) {
            $mReader = & $new @('EntryNumber', 'SequenceNumber', 'ParentPath', 'FileName', 'InUse', 'IsDirectory', 'IsAds', 'FileSize', 'Created0x10', 'Created0x30', 'LastModified0x10', 'ZoneIdContents') @('Created0x10', 'Created0x30') $false
            foreach ($row in $jRows) { [void]$mReader.Keys.Add($row[0]) }
            $mRows = $mReader.Read($mftCsv)
            foreach ($k in $mReader.ServicedKeys) { [void]$serviced.Add($k) }
            $mRows = @($mRows | Where-Object { $_[4] -ne 'True' -or ($jReader -and $jReader.ServicedKeys.Contains("$($_[0])-$($_[1])")) -or (& $wanted $_[0] $_[1] $_[3]) })
            if ($mReader.BadTime) { Add-Warning 'The $MFT CSV has an unknown time format. Make it again with MFTECmd, without --dt.' }
        } else { Add-Warning 'No $MFT data, so it is not known which files are still on disk.' }
    } catch { Add-Warning "Could not read the MFTECmd results: $($_.Exception.Message)" }
    if ($serviced.Count) { $jRows = @($jRows | Where-Object { -not $updated.Contains("$($_[0])-$($_[1])") -or -not $serviced.Contains("$($_[0])-$($_[1])") -or $names.Contains($_[3]) }) }

    # --- one life per file: an $MFT entry and sequence number, whatever its names
    $toPath = { param($folder, $name) $(if (-not $folder -or $folder -match 'PathUnknown') { '?' } else { $folder -replace '^\.', '' }) + '\' + $name }      # ? = folder unknown
    $noFolders = $jRows.Count -and -not @($jRows | Where-Object { $_[2] -and $_[2] -notmatch 'PathUnknown' }).Count
    if ($noFolders) { Add-Warning 'Without a readable $MFT, $J has no folders. Files were matched by name only, so different files with the same name can be mixed up.' }
    $lives = [ordered]@{}
    $newLife = { param($key) [PSCustomObject]@{ Key = $key; Names = New-Object 'Collections.Generic.List[string]'; Events = New-Object 'Collections.Generic.List[object]'; Created = $null; From = ''; Renamed = $null; Deleted = $null; Mft = $null; State = '' } }
    $open = @{}
    foreach ($row in @($jRows | Sort-Object { [long]$_[6] })) {
        $key = "$($row[0])-$($row[1])"; $path = & $toPath $row[2] $row[3]; $time = & $readTime $row[4]; $why = @($row[5] -split '\|' | ForEach-Object { $_.Trim() })
        if (-not $lives.Contains($key)) { $lives[$key] = & $newLife $key }
        $life = $lives[$key]; $old = @($open[$key]); $fresh = @($why | Where-Object { $old -notcontains $_ })
        $open[$key] = if ($why -contains 'Close') { @() } else { $why }
        $before = if ($life.Names.Count) { $life.Names[$life.Names.Count - 1] } else { '' }
        if ($before -ne $path) { $life.Names.Add($path) }
        if ($fresh -contains 'FileCreate' -and -not $life.Created) { $life.Created = $time; $life.From = '$J'; $life.Events.Add([PSCustomObject]@{ Time = $time; What = 'CREATED'; Path = $path; Was = ''; Usn = $row[6] }) }
        if ($fresh -contains 'RenameNewName' -and $before -and $before -ne $path) { $life.Renamed = $time; $life.Events.Add([PSCustomObject]@{ Time = $time; What = 'RENAMED'; Path = $path; Was = $before; Usn = $row[6] }) }
        if ($fresh -contains 'FileDelete') { $life.Deleted = $time; $life.Events.Add([PSCustomObject]@{ Time = $time; What = 'DELETED'; Path = $path; Was = ''; Usn = $row[6] }) }
        elseif (@($fresh | Where-Object { $_ -in 'DataOverwrite', 'DataExtend', 'DataTruncation' }).Count -and -not ($life.Created -and ($time - $life.Created).TotalSeconds -lt 60) -and -not @($old | Where-Object { $_ -like 'Data*' }).Count) {
            $life.Events.Add([PSCustomObject]@{ Time = $time; What = 'CHANGED'; Path = $path; Was = ''; Usn = $row[6] })
        }
    }
    $byEntry = @{}; foreach ($row in $mRows) { if ($row[6] -ne 'True') { if (-not $byEntry.ContainsKey($row[0])) { $byEntry[$row[0]] = New-Object 'Collections.Generic.List[object]' }; $byEntry[$row[0]].Add($row) } }
    foreach ($life in @($lives.Values)) {
        $entry, $seq = $life.Key -split '-'; $rows = @(if ($byEntry.ContainsKey($entry)) { $byEntry[$entry] })
        $life.Mft = $rows | Where-Object { ($_[4] -eq 'True' -and $_[1] -eq $seq) -or ($_[4] -ne 'True' -and [int]$_[1] -eq [int]$seq + 1) } | Select-Object -First 1
        $life.State = if ($life.Mft -and $life.Mft[4] -eq 'True') { 'On disk' } elseif (-not $mftCsv) { if ($life.Deleted) { 'Deleted' } else { 'Unknown, no $MFT' } } elseif ($life.Mft) { 'Deleted' } elseif ($rows.Count) { 'Deleted, record reused' } elseif ($life.Deleted) { 'Deleted' } else { 'Not in $MFT' }
    }
    foreach ($row in $mRows) {      # files that $J no longer remembers
        $key = "$($row[0])-$(if ($row[4] -eq 'True') { $row[1] } else { [int]$row[1] - 1 })"
        if ($lives.Contains($key) -or $row[5] -eq 'True' -or $row[6] -eq 'True') { continue }
        $life = & $newLife $key; $life.Mft = $row; $life.Names.Add((& $toPath $row[2] $row[3])); $life.State = if ($row[4] -eq 'True') { 'On disk' } else { 'Deleted' }; $lives[$key] = $life
    }
    foreach ($life in $lives.Values) {
        if ($life.Created -or -not $life.Mft) { continue }
        $life.Created = & $readTime $(if ($life.Mft[9]) { $life.Mft[9] } else { $life.Mft[8] }); $life.From = '$MFT'      # 0x30 is harder to fake, and empty if it equals 0x10
        if ($life.Created) { $life.Events.Insert(0, [PSCustomObject]@{ Time = $life.Created; What = 'CREATED'; Path = $life.Names[0]; Was = ''; Usn = '' }) }
    }

    # --- whose file is it?
    # The command or request closest in time that names the file. Others within 5 seconds of it count just as much.
    $owner = { param($refs, $time)
        $before = @($refs | Where-Object { $gap = ($time - $_.Time).TotalSeconds; $gap -ge -1 -and $gap -le 600 } | Sort-Object Time -Descending)
        $after = @($refs | Where-Object { $gap = ($_.Time - $time).TotalSeconds; $gap -gt 1 -and $gap -le 60 } | Sort-Object Time)
        $soon = $before.Count -and ($time - $before[0].Time).TotalSeconds -le 60
        $pick = if ($soon -or ($before.Count -and -not $after.Count)) { $before } elseif ($after.Count) { $after } else { @($refs | Sort-Object { [Math]::Abs(($_.Time - $time).TotalSeconds) }) }
        $same = @($pick | Where-Object { [Math]::Abs(($_.Time - $pick[0].Time).TotalSeconds) -le 5 })
        $strong = @($same | Where-Object { -not $_.Weak }); if ($strong.Count) { $same = $strong }
        $basis = if ($same[0].Weak) { 'Time window only' } elseif ($before.Count -and $pick[0] -eq $before[0]) { if ($same[0].IsRead) { 'Read by this IP just before' } else { 'Named in a command just before' } } elseif ($after.Count -and $pick[0] -eq $after[0]) { if ($same[0].IsRead) { 'Read by this IP just after' } else { 'Named in a command just after' } } else { 'Named by this IP at another time' }
        [PSCustomObject]@{ IPs = @($same | ForEach-Object { $_.IPs } | Select-Object -Unique); Basis = $basis; Step = $same[0].Step; Label = $same[0].Label }
    }
    $systemFolders = '(?i)^\\Windows\\(WinSxS|servicing|SoftwareDistribution|System32|SysWOW64|assembly|Microsoft\.NET|Prefetch)\\'
    $outputNames = @($webRows | Where-Object { $_.Row.Action -eq 'FILE READ' } | ForEach-Object { $_.Files } | Select-Object -Unique)
    $sysmonFiles = @($hostRows | Where-Object { $_.Action -eq 'HOST FILE CREATED' } | ForEach-Object { [PSCustomObject]@{ Time = $_.Time; Path = ($_.Details -replace '^.*? : [A-Za-z]:', '').ToLower() } })
    # Programs that ran get their own row, and so do files with a Windows name in the wrong place.
    $ranFiles = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase); foreach ($x in $infoOf.Values) { if ($x.IsStart -and $x.Process) { [void]$ranFiles.Add(($x.Process -replace '^[A-Za-z]:', '')) } }
    $leftOutFiles = @{}
    # Moving a file over another deletes the old one. Without a remark it would look as if the new one was deleted.
    $movedTo = @{}; foreach ($life in $lives.Values) { foreach ($v in $life.Events) { if ($v.What -eq 'RENAMED') { $k = $v.Path.ToLower(); if (-not $movedTo.ContainsKey($k)) { $movedTo[$k] = New-Object 'Collections.Generic.List[object]' }; $movedTo[$k].Add($v) } } }
    $replacedBy = { param($v) if ($v.What -eq 'DELETED' -and $movedTo.ContainsKey($v.Path.ToLower())) { @($movedTo[$v.Path.ToLower()] | Where-Object { [long]$_.Usn -gt [long]$v.Usn -and ($_.Time - $v.Time).TotalSeconds -le 1 } | ForEach-Object { $_.Was })[0] } }
    $rowsToShow = New-Object 'Collections.Generic.List[object]'; $history = New-Object 'Collections.Generic.List[object]'; $named = 0; $unnamed = 0
    foreach ($life in $lives.Values) {
        $isServiced = $serviced.Contains($life.Key)
        $mine = @(foreach ($p in @($life.Names | ForEach-Object { $_.ToLower() } | Select-Object -Unique)) {
            $leaf = ($p -split '\\')[-1]
            if ($refsByName.ContainsKey($leaf)) { $refsByName[$leaf] | Where-Object { if ($_.Path -and $p.StartsWith('?')) { $_.Path -notmatch $systemFolders } elseif ($_.Path) { $_.Path -eq $p } else { -not $isServiced -and -not (Get-NormalFile $p) } } }
        })
        $inTime = @($life.Events | Where-Object { (Get-WindowOwner $_.Time).Covered })
        $paths = @($life.Names | ForEach-Object { $_.ToLower() }); $exact = @($mine | Where-Object { $_.Path -and $paths -contains $_.Path }).Count
        if (-not $inTime.Count -and -not ($exact -and $life.Created -and $life.Created -lt $windows[0].First -and $life.Names[-1] -notmatch $systemFolders)) { continue }
        # Read only because its name is like one in a command, which meant another file.
        if ($isServiced -and -not $mine.Count -and -not $writtenTo.Contains($life.Key)) { [void]$updated.Add($life.Key); continue }
        if (-not $mine.Count -and -not @($inTime | Where-Object { $_.Path -match $programFile -and ($_.What -ne 'CHANGED' -or $isServiced -or (Test-WebFolder $_.Path)) }).Count) { continue }
        if ($mine.Count) { $named++ } else { $unnamed++ }
        # Not in the Timeline, only here in the history, with the reason: it must be proven, not guessed from the name.
        $normal = ''; $lastName = $life.Names[-1]; $folder = ($life.Names[0] -replace '\\[^\\]+$').ToLower()
        if ($lastName -notmatch $programFile -and $outputNames -contains ($lastName -split '\\')[-1]) { $normal = 'the output of a command, see the FILE READ row' }
        elseif (-not $exact -and $dismStarts.ContainsKey($folder) -and $life.Names.Count -eq 1 -and $life.Created -and ($dismStarts[$folder] - $life.Created).TotalSeconds -ge -5 -and ($dismStarts[$folder] - $life.Created).TotalSeconds -le 60) { $normal = 'DISM made it when it started' }
        elseif (-not $exact -and -not @($life.Names | Where-Object { $ranFiles.Contains($_) -or -not (Get-NormalFile $_) }).Count) {      # one that was started as a program is always shown
            $maker = Get-NormalFile $lastName
            # The test file of PowerShell lives for a moment only.
            if ($lastName -notmatch '__PSScriptPolicyTest_' -or ($life.Created -and $life.Deleted -and ($life.Deleted - $life.Created).TotalSeconds -le 10)) { $normal = "$maker made it" }
        }
        $hideRow = [bool]$normal; if ($normal) { $leftOutFiles[$normal] = 1 + $leftOutFiles[$normal] }
        # One hash per version: a new one starts each time the file is created or written again.
        $versions = @($life.Events | Where-Object { $_.What -in 'CREATED', 'CHANGED' }); foreach ($v in $versions) { if ($v.Path -notlike '`?*') { Add-ByPath $writeTimes $v.Path $v.Time } }
        $paths1 = @($life.Names | Where-Object { $_ -notlike '`?*' } | Select-Object -Unique); $hashAt = @{}
        $hashFor = { param($time)
            $start = $null; $end = $life.Deleted; foreach ($x in $versions) { if ($x.Time -le $time) { $start = $x.Time } elseif (-not $end -or $x.Time -lt $end) { $end = $x.Time; break } }
            $k = "$($start.Ticks)"; if (-not $hashAt.ContainsKey($k)) { $hashAt[$k] = Get-FileSha1 $paths1 $start $end $(if ($life.State -eq 'On disk' -and $life.Mft -and $end -eq $life.Deleted) { $life.Mft[7] }) ($versions.Count -gt 1) }
            $hashAt[$k]
        }
        $isFolder = $life.Mft -and $life.Mft[5] -eq 'True'
        $who = $null
        foreach ($v in $inTime) {
            $own = if ($mine.Count) { & $owner $mine $v.Time } else { [PSCustomObject]@{ IPs = @((Get-WindowOwner $v.Time).IPs); Basis = 'Time window only'; Step = ''; Label = '' } }
            if (-not $who) {
                $who = $own
                if ($v.What -eq 'CREATED' -and -not $hideRow -and $own.IPs.Count -eq 1 -and $own.Basis -ne 'Time window only') { $createdBy[$own.IPs[0]] = 1 + $createdBy[$own.IPs[0]] }
            }
            if ($hideRow -or ($v.What -eq 'CHANGED' -and -not $mine.Count -and -not $isServiced -and -not (Test-WebFolder $v.Path))) { continue }
            if ($v.What -eq 'CREATED' -and @($sysmonFiles | Where-Object { $_.Path -eq $v.Path -and [Math]::Abs(($_.Time - $v.Time).TotalSeconds) -le 2 }).Count) { continue }
            $rowsToShow.Add([PSCustomObject]@{ V = $v; Own = $own; Named = $mine.Count -gt 0; From = $(if ($v.Usn) { '$J' } else { '$MFT' }); Hash = $(if (-not $isFolder) { & $hashFor $v.Time }) })
        }
        if (-not $who) { $who = & $owner $mine $windows[0].First }
        $m = $life.Mft; $remarks = @()
        if ($m) {
            $si = & $readTime $m[8]; $real = if ($life.From -eq '$J') { $life.Created } elseif ($m[9]) { & $readTime $m[9] }
            if ($si -and $real -and ($real - $si).TotalSeconds -gt 2) { $remarks += "Creation time was changed: it shows $(Format-Utc $si), but the file appeared at $(Format-Utc $real). Attackers do this, and so do installers and unpackers." }
            if ($m[11]) { $remarks += "Downloaded: $(Get-Short (Get-OneLine $m[11]) 300)" }
        }
        $by = @($life.Events | ForEach-Object { & $replacedBy $_ })[0]; if ($by) { $remarks += "Replaced by $by" }
        if ($mine.Count -and -not @($paths | Where-Object { -not $_.StartsWith('?') }).Count) { $remarks += 'Folder unknown, so only the name matches' }
        if (-not $inTime.Count) { $remarks += 'Was there before the attack' }
        if ($normal) { $remarks += "Not in the Timeline: $normal" }
        if ($isServiced -and @($inTime | Where-Object { $_.What -eq 'CHANGED' }).Count) { $remarks += 'A file of Windows that was written to in place. Updates do not do that' }
        $hash1 = if (-not $isFolder) { & $hashFor $(if ($life.Deleted) { $life.Deleted } else { [datetime]::MaxValue.AddDays(-1) }) }
        $history.Add([PSCustomObject][ordered]@{
            AttackerIPs = Join-Ips $who.IPs; IPCount = $(if ($who.IPs.Count) { $who.IPs.Count } else { '' }); IPBasis = $(if ($who.IPs.Count) { $who.Basis } else { '' }); Step = $who.Step
            Path = ConvertTo-SafeText $life.Names[$life.Names.Count - 1]; Names = ConvertTo-SafeText ($life.Names -join ' -> '); State = $life.State
            CreatedUtc = Format-Utc $life.Created; CreatedFrom = $life.From; RenamedUtc = Format-Utc $life.Renamed; DeletedUtc = Format-Utc $life.Deleted
            ModifiedUtc = $(if ($m) { Format-Utc (& $readTime $m[10]) } else { '' }); Size = $(if ($m) { $m[7] } else { '' }); FileSHA1 = "$($hash1.SHA1)"; FileSHA1Source = ConvertTo-SafeText $hash1.Source
            NamedInLogs = $mine.Count -gt 0; NamedBy = $who.Label; Note = ConvertTo-SafeText ($remarks -join ' | '); MftEntry = $life.Key
        })
    }
    $fileHistory = @($history | Sort-Object CreatedUtc, Path)

    # --- timeline rows. Many unnamed files at once, like an unpacked archive, become one row.
    $groups = New-Object 'Collections.Generic.List[object]'; $last = @{}
    foreach ($row in @($rowsToShow | Sort-Object { $_.V.Time }, { [long]$_.V.Usn })) {      # $J records can share a time; their number gives the order
        $k = if ($row.Named -or $ranFiles.Contains($row.V.Path) -or (Test-FakeName $row.V.Path)) { '' } else { "$($row.V.What)|$(@($row.V.Path -split '\\' | Select-Object -SkipLast 1 | Select-Object -First 5) -join '\')|$($row.Own.IPs -join ',')" }
        if ($k -and $last[$k] -and ($row.V.Time - $last[$k][$last[$k].Count - 1].V.Time).TotalSeconds -le 60) { $last[$k].Add($row); continue }
        $g = New-Object 'Collections.Generic.List[object]'; $g.Add($row); $groups.Add($g); if ($k) { $last[$k] = $g }
    }
    $fileItems = @(foreach ($g in $groups) {
        for ($i = 0; $i -lt $(if ($g.Count -gt 3) { 1 } else { $g.Count }); $i++) {
            $part = @(if ($g.Count -gt 3) { $g } else { $g[$i] }); $row = $part[0]; $v = $row.V
            $text = if ($part.Count -gt 1) { "$($part.Count) $(if ($v.What -eq 'CREATED') { 'new ' })programs or scripts in $(@($v.Path -split '\\' | Select-Object -SkipLast 1 | Select-Object -First 5) -join '\'): $(@($part | Select-Object -First 3 | ForEach-Object { ($_.V.Path -split '\\')[-1] }) -join ', '), ... See File_History." }
                else { "$($v.Path)$(if ($v.Was) { "  (was $($v.Was))" })$(if ($by = & $replacedBy $v) { "  (replaced by $by)" })$(if (-not $row.Named) { '  [no log names it]' })" }
            [PSCustomObject]@{ Time = $v.Time; Action = "FILE $($v.What)"; Path = $(if ($part.Count -eq 1) { $v.Path } else { '' }); Details = $text; Own = $row.Own; Usn = $v.Usn; Source = $(if ($row.From -eq '$J' -and $usnCsv) { $usnCsv } else { $mftCsv }); Named = $row.Named; Hash = $(if ($part.Count -eq 1) { $row.Hash }) }
        }
    })
    $fileNote += "; $named file(s) named in the logs, $unnamed new or changed program(s) or script(s) that no log names"
    if ($leftOutFiles.Count) { $fileNote += "; not in the Timeline: $(@($leftOutFiles.Keys | Sort-Object | ForEach-Object { "$($leftOutFiles[$_]) ($_)" }) -join ', ')" }
    if ($updated.Count) { $fileNote += "; $($updated.Count) file(s) of Windows Update left out" }
    Show-Step "[+] $named files named in the logs, $unnamed others"
}

# ---------- 5d. One timeline ----------
$hostTimes = @{}
$hostItems = @($hostRows | ForEach-Object {
    $step = if ($_.Root) { $_.Root.Step } elseif ($_.Link) { $_.Link.Step } else { '' }
    if ($step) {
        if (-not $hostTimes.ContainsKey($step)) { $hostTimes[$step] = New-Object 'Collections.Generic.List[datetime]' }
        $hostTimes[$step].Add($_.Time)
    }
    [PSCustomObject]@{ H = $_; Step = $step; Sort = $_.Time.Ticks }
})
# IIS times have whole seconds only. Within that limit: the request goes before its command, a read after it.
$web = @($webRows | ForEach-Object {
    $w = $_; $root = $w.Root; $sort = $w.Time.Ticks
    $new = [ordered]@{ Step = $w.Step; EventTimeUtc = $w.Row.EventTimeUtc; Source = 'WEB'; AttackerIPs = Join-Ips $w.IPs; IPCount = $(if ($w.IPs.Count) { $w.IPs.Count } else { '' }) }
    foreach ($p in $w.Row.PSObject.Properties) {
        if ($p.Name -ne 'EventTimeUtc') { $new[$p.Name] = $p.Value }
        if ($p.Name -eq 'Details') { $new.MITRE = ''; $new.Alerts = ''; $new.User = ''; $new.Process = ''; $new.FileSHA1 = ''; $new.FileSHA1Source = ''; $new.LinkedTo = ''; $new.LinkedBy = ''; $new.IPBasis = $(if ($w.IPs.Count -gt 1) { "$($w.IPs.Count) IPs fit the time of this file" } elseif ($w.IPs.Count) { 'Request' } else { '' }) }
    }
    $new.EventId = ''; $new.EventRecordId = ''; $new.EventLog = ''
    if ($root) {
        $sort = [Math]::Min($sort, $root.Time.Ticks)
        if ($root.Line) {
            $core = if ($root.Line -match '(?i)^"?[^"]*?cmd(?:\.exe)?"?\s+/c\s+\(chcp 65001\s*>\s*nul & (.+)\) > \S+ 2>&1$') { $Matches[1] } else { $root.Line }
            $decoded = Get-OneLine (Get-DecodedCommand $root.Line)
            $logName = if ($root.Event.Channel -like '*Sysmon*') { 'Sysmon' } else { 'Security' }
            $new.Details = ConvertTo-SafeText ("Runs: $(Get-Short $core 500)" + $(if ($decoded) { "  [decoded: $(Get-Short $decoded 1000)]" }) + "  [from $logName event record $($root.Event.Record), matched by time$(if ($root.Fit -gt 1) { "; $($root.Fit) requests fit" })]")
        }
    }
    elseif ($w.Row.Action -eq 'FILE READ' -and $hostTimes.ContainsKey($w.Step)) {
        $last = $hostTimes[$w.Step] | Where-Object { $_ -lt $w.Time.AddSeconds(1) } | Sort-Object | Select-Object -Last 1
        if ($last -and $last.Ticks -ge $sort) { $sort = $last.Ticks + 1 }
    }
    [PSCustomObject]@{ Row = [PSCustomObject]$new; Step = $w.Step; Sort = $sort; W = $w; H = $null; F = $null }
})
$columns = @(if ($web.Count) { $web[0].Row.PSObject.Properties.Name } else { 'Step', 'EventTimeUtc', 'Source', 'AttackerIPs', 'IPCount', 'Action', 'Details', 'MITRE', 'Alerts', 'User', 'Process', 'FileSHA1', 'FileSHA1Source', 'LinkedTo', 'LinkedBy', 'IPBasis', 'RequestId', 'EventId', 'EventRecordId', 'EventLog' })
$fromHost = @($hostItems | ForEach-Object {
    $h = $_.H; $new = [ordered]@{}; foreach ($c in $columns) { $new[$c] = '' }
    $new.EventTimeUtc = Format-Utc $h.Time; $new.Source = 'HOST'; $new.Action = $h.Action; $new.Details = ConvertTo-SafeText $h.Details
    $new.Alerts = ConvertTo-SafeText ($h.Alerts -join '; '); $new.User = ConvertTo-SafeText $h.User; $new.Process = ConvertTo-SafeText $h.Process
    # The hash of the program in the Process column, or of the file the row is about.
    $about = if ($h.Target) { $h.Target } elseif ($h.Action -eq 'HAYABUSA ALERT') { $h.Process } else { '' }
    if ($about) {
        $own = $hashOfEvent["$($h.Event.Computer)|$($h.Event.Id)|$($h.Event.Record)"]
        if ($own -and $own.SHA1) { $hash1 = [PSCustomObject]@{ SHA1 = $own.SHA1; Source = "Sysmon event $($own.Id)" } }
        elseif ($h.Action -eq 'HOST FILE CREATED') { $k = Get-PathKey $about; $hash1 = Get-FileSha1 $about $h.Time (@($(if ($writeTimes.ContainsKey($k)) { $writeTimes[$k] }) | Where-Object { $_ -gt $h.Time.AddSeconds(2) } | Sort-Object)[0]) $null $false }
        else {      # a program start that only the Security log has
            $k = Get-PathKey $about; $writes = @(if ($writeTimes.ContainsKey($k)) { $writeTimes[$k] } ) | Sort-Object
            $hash1 = Get-FileSha1 $about (@($writes | Where-Object { $_ -le $h.Time.AddSeconds(2) })[-1]) (@($writes | Where-Object { $_ -gt $h.Time.AddSeconds(2) })[0]) $null $false
        }
        $new.FileSHA1 = $hash1.SHA1; $new.FileSHA1Source = ConvertTo-SafeText "$(($about -split '\\')[-1]): $($hash1.Source)"
    }
    $new.LinkedTo = $h.LinkedTo; $new.LinkedBy = $h.By; if ($h.Link) { $new.RequestId = $h.Link.Row.RequestId }
    if ($h.IPs.Count) { $new.AttackerIPs = Join-Ips $h.IPs; $new.IPCount = $h.IPs.Count; $new.IPBasis = $h.Basis }
    $new.EventId = $h.Event.Id; $new.EventRecordId = $h.Event.Record; $new.EventLog = $h.Event.File
    [PSCustomObject]@{ Row = [PSCustomObject]$new; Step = $_.Step; Sort = $_.Sort; W = $null; H = $h; F = $null }
})
$fromFiles = @($fileItems | ForEach-Object {
    $new = [ordered]@{}; foreach ($c in $columns) { $new[$c] = '' }
    $new.EventTimeUtc = Format-Utc $_.Time; $new.Source = 'FILE'; $new.Action = $_.Action; $new.Details = ConvertTo-SafeText $_.Details
    if ($_.Named) { $new.LinkedTo = $_.Own.Label; $new.LinkedBy = 'File name' }
    if ($_.Own.IPs.Count) { $new.AttackerIPs = Join-Ips $_.Own.IPs; $new.IPCount = $_.Own.IPs.Count; $new.IPBasis = $_.Own.Basis }
    if ($_.Hash) { $new.FileSHA1 = $_.Hash.SHA1; $new.FileSHA1Source = ConvertTo-SafeText $_.Hash.Source }
    $new.EventRecordId = $_.Usn; $new.EventLog = $_.Source
    [PSCustomObject]@{ Row = [PSCustomObject]$new; Step = $_.Own.Step; Sort = $_.Time.Ticks; W = $null; H = $null; F = $_ }
})
$n = 0; $stepNumber = @{}
$combined = @(@($web) + @($fromHost) + @($fromFiles) | ForEach-Object { $n++; [PSCustomObject]@{ Item = $_; Sort = $_.Sort; N = $n } } | Sort-Object Sort, N | ForEach-Object {
    $i = $_.Item
    if ($i.Step -and -not $stepNumber.ContainsKey($i.Step)) { $stepNumber[$i.Step] = $stepNumber.Count + 1 }
    $i.Row.Step = if ($i.Step) { $stepNumber[$i.Step] } else { '' }
    $i.Row
})
foreach ($f in $fileHistory) { $f.Step = if ($f.Step -and $stepNumber.ContainsKey($f.Step)) { $stepNumber[$f.Step] } else { '' } }
$alertRows = @($alerts | Sort-Object Time | ForEach-Object {
    $a = $_; $row = $null
    if ($a.Target) { $row = @($fromHost | Where-Object { $_.H -eq $a.Target })[0].Row }
    [PSCustomObject][ordered]@{
        TimeUtc = $a.Time.ToString('yyyy-MM-dd HH:mm:ss.fff', $inv); Level = $a.Level; Rule = ConvertTo-SafeText $a.Raw.RuleTitle; Relation = $a.Relation
        AttackerIPs = $row.AttackerIPs; IPCount = $row.IPCount; Step = $row.Step; TimelineAction = $row.Action; TimelineTimeUtc = $row.EventTimeUtc; TimelineRecordId = $row.EventRecordId
        Computer = ConvertTo-SafeText $a.Raw.Computer; Channel = ConvertTo-SafeText $a.Raw.Channel; EventId = $a.Raw.EventID; RecordId = $a.Raw.RecordID
        MitreTags = ConvertTo-SafeText $a.Raw.MitreTags; Details = ConvertTo-SafeText $a.Raw.Details; RuleFile = ConvertTo-SafeText $a.Raw.RuleFile; EventLog = ConvertTo-SafeText $a.Raw.EvtxFile
    }
})

# ---------- 5g. MITRE ATT&CK ----------
# Names and IDs are those of ATT&CK v20.1. A rule looks at the program that runs and its arguments, not at words anywhere in the text.
$attackVersion = 'v20.1'
$attackNames = @{
    'T1003.001' = 'OS Credential Dumping: LSASS Memory|Credential Access'; 'T1003.002' = 'OS Credential Dumping: Security Account Manager|Credential Access'; 'T1003.003' = 'OS Credential Dumping: NTDS|Credential Access'
    'T1005' = 'Data from Local System|Collection'; 'T1007' = 'System Service Discovery|Discovery'; 'T1012' = 'Query Registry|Discovery'; 'T1016' = 'System Network Configuration Discovery|Discovery'
    'T1018' = 'Remote System Discovery|Discovery'; 'T1027' = 'Obfuscated Files or Information|Stealth'; 'T1027.010' = 'Obfuscated Files or Information: Command Obfuscation|Stealth'; 'T1033' = 'System Owner/User Discovery|Discovery'
    'T1036.005' = 'Masquerading: Match Legitimate Resource Name or Location|Stealth'; 'T1047' = 'Windows Management Instrumentation|Execution'; 'T1049' = 'System Network Connections Discovery|Discovery'
    'T1053.005' = 'Scheduled Task/Job: Scheduled Task|Execution, Persistence, Privilege Escalation'; 'T1057' = 'Process Discovery|Discovery'
    'T1059.001' = 'Command and Scripting Interpreter: PowerShell|Execution'; 'T1059.003' = 'Command and Scripting Interpreter: Windows Command Shell|Execution'
    'T1069.001' = 'Permission Groups Discovery: Local Groups|Discovery'; 'T1069.002' = 'Permission Groups Discovery: Domain Groups|Discovery'; 'T1070.004' = 'Indicator Removal: File Deletion|Stealth'
    'T1074.001' = 'Data Staged: Local Data Staging|Collection'; 'T1082' = 'System Information Discovery|Discovery'; 'T1083' = 'File and Directory Discovery|Discovery'
    'T1087.001' = 'Account Discovery: Local Account|Discovery'; 'T1087.002' = 'Account Discovery: Domain Account|Discovery'; 'T1098.007' = 'Account Manipulation: Additional Local or Domain Groups|Persistence, Privilege Escalation'
    'T1071.001' = 'Application Layer Protocol: Web Protocols|Command and Control'; 'T1105' = 'Ingress Tool Transfer|Command and Control'; 'T1106' = 'Native API|Execution'; 'T1112' = 'Modify Registry|Defense Impairment, Persistence'
    'T1134.001' = 'Access Token Manipulation: Token Impersonation/Theft|Stealth, Privilege Escalation'; 'T1135' = 'Network Share Discovery|Discovery'
    'T1136.001' = 'Create Account: Local Account|Persistence'; 'T1136.002' = 'Create Account: Domain Account|Persistence'; 'T1140' = 'Deobfuscate/Decode Files or Information|Stealth'
    'T1190' = 'Exploit Public-Facing Application|Initial Access'; 'T1197' = 'BITS Jobs|Stealth, Persistence, Execution'; 'T1218.005' = 'System Binary Proxy Execution: Mshta|Stealth'
    'T1218.010' = 'System Binary Proxy Execution: Regsvr32|Stealth'; 'T1218.011' = 'System Binary Proxy Execution: Rundll32|Stealth'; 'T1222.001' = 'File and Directory Permissions Modification: Windows Permissions|Defense Impairment'
    'T1482' = 'Domain Trust Discovery|Discovery'; 'T1489' = 'Service Stop|Impact'; 'T1490' = 'Inhibit System Recovery|Impact'; 'T1505.003' = 'Server Software Component: Web Shell|Persistence'
    'T1518.001' = 'Software Discovery: Security Software Discovery|Discovery'; 'T1529' = 'System Shutdown/Reboot|Impact'; 'T1543.003' = 'Create or Modify System Process: Windows Service|Persistence, Privilege Escalation'
    'T1547.001' = 'Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder|Persistence, Privilege Escalation'; 'T1552.001' = 'Unsecured Credentials: Credentials In Files|Credential Access'
    'T1560.001' = 'Archive Collected Data: Archive via Utility|Collection'; 'T1564.001' = 'Hide Artifacts: Hidden Files and Directories|Stealth'; 'T1564.003' = 'Hide Artifacts: Hidden Window|Stealth'
    'T1620' = 'Reflective Code Loading|Stealth'; 'T1685' = 'Disable or Modify Tools|Defense Impairment'; 'T1685.001' = 'Disable or Modify Tools: Disable or Modify Windows Event Log|Defense Impairment'
    'T1685.005' = 'Disable or Modify Tools: Clear Windows Event Logs|Defense Impairment'; 'T1686' = 'Disable or Modify System Firewall|Defense Impairment'; 'T1686.003' = 'Disable or Modify System Firewall: Windows Host Firewall|Defense Impairment'
}
# IDs that ATT&CK replaced. Hayabusa rules can still carry the old ones.
$attackReplaced = @{ 'T1070.001' = 'T1685.005'; 'T1562' = 'T1685'; 'T1562.001' = 'T1685'; 'T1562.002' = 'T1685.001'; 'T1562.004' = 'T1686'; 'T1562.006' = 'T1685'; 'T1562.010' = 'T1689'; 'T1574.002' = 'T1574.001'; 'T1086' = 'T1059.001'; 'T1060' = 'T1547.001'; 'T1089' = 'T1685'; 'T1100' = 'T1505.003' }
$needsAdmin = 'T1003.001', 'T1003.002', 'T1003.003', 'T1098.007', 'T1136.001', 'T1136.002', 'T1490', 'T1543.003', 'T1685', 'T1685.001', 'T1685.005', 'T1686.003'
$scriptPage = '(?i)\.(aspx|ashx|asmx|asp|asa|svc|soap|cshtml|vbhtml|php|jsp)$'

# Takes a command line apart: every program in it, also inside cmd /c, powershell -c, -enc and tools that run a command for someone else.
function Get-CommandParts([string]$Text, [int]$Depth = 0, [bool]$Wrapped = $false) {
    if ($Depth -gt 6 -or -not $Text) { return }
    if ($Text.Length -gt 20000) { $Text = $Text.Substring(0, 20000) }
    $Text = $Text -replace '\d?>\s*&\s*\d', ' '
    $pieces = New-Object 'Collections.Generic.List[string]'; $now = New-Object Text.StringBuilder
    foreach ($m in [regex]::Matches($Text, '"(?:\\"|[^"])*"|''[^'']*''|[&|;\r\n]+|[^"''&|;\r\n]+|.')) {
        if ($m.Value -match '^[&|;\r\n]+$') { $pieces.Add($now.ToString()); [void]$now.Clear() } else { [void]$now.Append($m.Value) }
    }
    $pieces.Add($now.ToString())
    foreach ($piece in $pieces) {
        $s = ($piece.Trim() -replace '^[\s(@{]+', '') -replace '\^(?=\S)', ''
        $s = $s -replace '\)*\s*\d?>>?\s*("[^"]*"|[^\s"]+)\s*$', ''
        while ($s.EndsWith(')') -and ($s -replace '[^)]').Length -gt ($s -replace '[^(]').Length) { $s = $s.Substring(0, $s.Length - 1).TrimEnd() }
        $s = $s -replace '^\$[\w:]+\s*=\s*\(*', '' -replace '(?i)^(start|call)\b(\s+/\w+|\s+"[^"]*"(?=\s))*\s+', ''
        if ($s -notmatch '^(?:"([^"]+)"|''([^'']+)''|([^\s"''(){}<>,]+))') { continue }
        $first = "$($Matches[1])$($Matches[2])$($Matches[3])"; $rest = $s.Substring($Matches[0].Length)
        if ($first -match '^([A-Za-z]+)(/.+)$') { $first = $Matches[1]; $rest = $Matches[2] + $rest }      # dir/s
        $program = (($first -split '[\\/]')[-1] -replace '(?i)\.(exe|com|cmd|bat)$', '').ToLower()
        [PSCustomObject]@{ Program = $program; File = $first; Text = $s; Args = $rest.Trim(); Bare = $s -replace '"(?:\\"|[^"])*"|''[^'']*''', '""'; Wrapped = $Wrapped }
        $inner = ''; $by = $Wrapped
        if ($program -eq 'cmd') { if ($rest -match '(?is)^.*?/[ckr]\s*(.+)$') { $inner = $Matches[1] -replace '(?s)^"(.*)"\s*$', '$1' } }
        elseif ($program -in 'powershell', 'pwsh') {
            $inner = Get-DecodedCommand $s
            if (-not $inner -and $rest -notmatch '(?i)\s-(f|file|e|ec|en|enc\w*)\s') {
                $inner = $rest -replace '(?i)^(\s*-(nop\w*|noni\w*|nol\w*|noe\w*|sta|mta)\b|\s*-(w\w*|ep|ex\w*|v\w*|inputformat|outputformat)\s+\S+)*\s*', '' -replace '(?i)^-c\w*\s+', ''
                if ($inner -match '(?s)^"((?:\\"|[^"])*)"') { $inner = $Matches[1] -replace '\\"', '"' }
            }
        }
        elseif ($rest -match '(?is)(?:^|\s)-cmd\s+(.+)$' -or ($program -match 'potato|printspoofer|psexec' -and $rest -match '(?is)\s(?:-c|-p|-a|-s|-i)\s+(.+)$')) { $inner = $Matches[1] -replace '(?s)^"(.*)"\s*$', '$1'; $by = $true }
        if ($inner) { Get-CommandParts $inner ($Depth + 1) $by }
    }
}

# What one program call means. Confirmed: the command itself says so. Likely: it needs an interpretation.
function Get-PartTechniques($Part) {
    $p = $Part.Program; $s = $Part.Text; $b = $Part.Bare; $a = $Part.Args
    $say = { param($id, $level, $why, $target) [PSCustomObject]@{ Id = $id; Level = $level; Why = $why; Target = "$target".Trim('"', "'", ' ', ')') } }
    $has = { param($names) $b -match "(?i)(?<![\w-])(?:$names)(?![\w-])" }
    $argument = { param($names) if ($s -match "(?i)\s-(?:$names)[\s:]+(`"[^`"]+`"|'[^']+'|[^\s;)]+)") { $Matches[1] } else { '' } }

    if ($p -eq 'cmd') { & $say 'T1059.003' 'Confirmed' 'cmd.exe runs a command' }
    if ($p -in 'powershell', 'pwsh') {
        & $say 'T1059.001' 'Confirmed' 'PowerShell runs a command'
        if (Get-DecodedCommand $s) { & $say 'T1027.010' 'Confirmed' 'The command is hidden as base64' }
        if ($s -match '(?i)\s-w\w*\s+(hidden|1)\b') { & $say 'T1564.003' 'Confirmed' 'The PowerShell window is hidden' }
    }
    $fake = if ($Part.File -match '[\\/]') { Test-FakeName $Part.File }
    if ($fake) { & $say 'T1036.005' $fake "Runs a program with a Windows name outside the Windows folders: $($Part.File)" }

    # --- downloads
    $get = $null
    if ($p -eq 'certutil' -and $a -match '(?i)[-/](urlcache|verifyctl|url)\b' -and $a -match '(?i)(https?|ftp)://') { $get = @('Confirmed', 'certutil downloads a file', $(if ($a -match '("[^"]+"|\S+)\s*$' -and $Matches[1] -notmatch '://') { $Matches[1] })) }
    elseif ((& $has 'Invoke-WebRequest|iwr|Invoke-RestMethod|irm') -or ($p -in 'curl', 'wget' -and $a -match '://')) {
        $out = & $argument 'OutFile|o|output'; $get = if ($out) { @('Confirmed', 'Downloads a file', $out) } elseif (& $has 'IEX|Invoke-Expression') { @('Confirmed', 'Downloads code and runs it in memory', '') } else { @('Likely', 'Gets something from the web; not shown what it does with it', '') }
    }
    elseif ($b -match '(?i)\.DownloadFile\s*\(') { $get = @('Confirmed', 'Downloads a file', $(if ($s -match '(?i)DownloadFile\s*\([^,]+,\s*("[^"]+"|''[^'']+'')') { $Matches[1] })) }
    elseif ($b -match '(?i)\.Download(String|Data)\s*\(') { $get = if (& $has 'IEX|Invoke-Expression') { @('Confirmed', 'Downloads code and runs it in memory', '') } else { @('Likely', 'Downloads text into memory; not shown what it does with it', '') } }
    elseif ($p -eq 'bitsadmin' -and $a -match '(?i)/(transfer|addfile)\b') { $get = @('Confirmed', 'BITS downloads a file', $(if ($a -match '("[^"]+"|\S+)\s*$') { $Matches[1] })); & $say 'T1197' 'Confirmed' 'Uses a BITS job' }
    elseif (& $has 'Start-BitsTransfer') { $get = @('Confirmed', 'BITS downloads a file', (& $argument 'Destination')); & $say 'T1197' 'Confirmed' 'Uses a BITS job' }
    if ($get) {
        if ($s -match '(?i)https?://([\w-]+\.)*(windowsupdate|microsoft)\.com[/:"'']') { $get[0] = 'Likely'; $get[1] += ', from a Microsoft server' }
        & $say 'T1105' $get[0] $get[1] $get[2]
        $fake = Test-FakeName ("$($get[2])".Trim('"', "'")); if ($fake) { & $say 'T1036.005' $fake 'Saves the download under a Windows name outside the Windows folders' $get[2] }
    }
    if ($p -in 'move', 'ren', 'rename', 'copy', 'xcopy' -and $a -match '("[^"]+"|\S+)\s*$') { $to = $Matches[1].Trim('"'); $fake = Test-FakeName $to; if ($fake) { & $say 'T1036.005' $fake 'Gives a file a Windows name outside the Windows folders' $to } }
    if ($p -eq 'certutil' -and $a -match '(?i)[-/]decode(hex)?\b') { & $say 'T1140' 'Confirmed' 'certutil decodes a file' }

    # --- looking around
    if ($p -eq 'whoami') { & $say 'T1033' 'Confirmed' 'Asks which user it runs as'; if ($a -match '(?i)/(groups|all)\b') { & $say 'T1069.001' 'Confirmed' 'Asks for the groups of the user' } }
    elseif ($p -in 'quser', 'qwinsta' -or ($p -eq 'query' -and $a -match '(?i)^(user|session)')) { & $say 'T1033' 'Confirmed' 'Lists signed-in users' }
    elseif ($p -in 'hostname', 'systeminfo' -or (& $has 'Get-ComputerInfo') -or ($p -eq 'wmic' -and $a -match '(?i)^(os|computersystem|qfe)\b')) { & $say 'T1082' 'Confirmed' 'Asks for details of the computer' }
    elseif ($p -in 'ipconfig', 'arp' -or ($p -eq 'route' -and $a -match '(?i)^print') -or (& $has 'Get-NetIPConfiguration|Get-NetIPAddress|Get-NetRoute')) { & $say 'T1016' 'Confirmed' 'Asks for network settings' }
    elseif ($p -eq 'netstat' -or (& $has 'Get-NetTCPConnection')) { & $say 'T1049' 'Confirmed' 'Lists network connections' }
    elseif ($p -eq 'tasklist' -or (& $has 'Get-Process')) { & $say 'T1057' 'Confirmed' 'Lists processes' }
    elseif (($p -eq 'sc' -and $a -match '(?i)^(query|queryex|qc)\b') -or (& $has 'Get-Service')) { & $say 'T1007' 'Confirmed' 'Lists services' }
    elseif ($p -in 'dir', 'tree', 'ls', 'get-childitem', 'gci') {
        if ($a -match '(?i)\.\w{2,4}"?\s*$' -and $a -notmatch '[*?]') { & $say 'T1083' 'Likely' 'Looks at one file, perhaps only to check its own' } else { & $say 'T1083' 'Confirmed' 'Lists files and folders' }
    }
    elseif ($p -eq 'nltest' -and $a -match '(?i)trust') { & $say 'T1482' 'Confirmed' 'Asks for domain trusts' }
    elseif ((& $has 'Get-NetFirewallProfile|Get-NetFirewallRule') -or ($p -eq 'netsh' -and $a -match '(?i)^(adv)?firewall\b.*\bshow\b')) { & $say 'T1518.001' 'Likely' 'Looks at the firewall settings' }
    elseif (& $has 'Get-MpComputerStatus|Get-MpPreference') { & $say 'T1518.001' 'Confirmed' 'Looks at the Defender settings' }

    # --- accounts, groups, shares, services
    if ($p -in 'net', 'net1') {
        if ($a -match '(?i)^users?\b') {
            if ($a -match '(?i)\s/add\b') { & $say $(if ($a -match '(?i)/dom') { 'T1136.002' } else { 'T1136.001' }) 'Confirmed' 'Creates an account' }
            elseif ($a -match '(?i)/dom') { & $say 'T1087.002' 'Confirmed' 'Lists domain accounts' }
            elseif ($a -match '(?i)^users?(\s+[^\s/]+)?\s*$') { & $say 'T1087.001' 'Confirmed' 'Lists local accounts' }
        }
        elseif ($a -match '(?i)^(local)?group\b') { if ($a -match '(?i)\s/add\b') { & $say 'T1098.007' 'Confirmed' 'Adds an account to a group' } elseif ($a -notmatch '(?i)/del') { & $say $(if ($a -match '(?i)^group|/dom') { 'T1069.002' } else { 'T1069.001' }) 'Confirmed' 'Lists groups or their members' } }
        elseif ($a -match '(?i)^share\s*$') { & $say 'T1135' 'Confirmed' 'Lists shares' }
        elseif ($a -match '(?i)^view\b') { & $say 'T1018' 'Confirmed' 'Lists other computers' }
        elseif ($a -match '(?i)^start\s*$') { & $say 'T1007' 'Confirmed' 'Lists services' }
    }
    if (& $has 'Get-LocalUser') { & $say 'T1087.001' 'Confirmed' 'Lists local accounts' }
    if (& $has 'New-LocalUser') { & $say 'T1136.001' 'Confirmed' 'Creates an account' }
    if (& $has 'Add-LocalGroupMember') { & $say 'T1098.007' 'Confirmed' 'Adds an account to a group' }
    if (($p -in 'net', 'net1', 'sc' -and $a -match '(?i)^stop\s+"?([\w -]+)') -or ($b -match '(?i)(?<![\w-])Stop-Service\s+(?:-\w+\s+)?([\w-]+)')) {
        if ($Matches[1] -match '(?i)^(WinDefend|MsMpSvc|Sense|mpssvc|WdNisSvc|Sysmon\w*)') { & $say 'T1685' 'Confirmed' 'Stops a security service' } elseif ($Matches[1] -match '(?i)^EventLog') { & $say 'T1685.001' 'Confirmed' 'Stops the event log' } else { & $say 'T1489' 'Confirmed' 'Stops a service' }
    }
    if (($p -eq 'sc' -and $a -match '(?i)^(\\\\\S+\s+)?create\b') -or (& $has 'New-Service')) { & $say 'T1543.003' 'Confirmed' 'Creates a service' }
    if (($p -eq 'schtasks' -and $a -match '(?i)/create\b') -or (& $has 'Register-ScheduledTask')) { & $say 'T1053.005' 'Confirmed' 'Creates a scheduled task' }
    if (($p -eq 'wmic' -and $a -match '(?i)process\s+call\s+create') -or ((& $has 'Invoke-WmiMethod|Invoke-CimMethod') -and $s -match '(?i)Win32_Process')) { & $say 'T1047' 'Confirmed' 'Starts a program through WMI' }

    # --- registry
    $writes = ($p -eq 'reg' -and $a -match '(?i)^add\b') -or ((& $has 'Set-ItemProperty|New-ItemProperty|sp') -and $s -match '(?i)HKLM|HKCU|HKEY_|Registry::')
    if ($writes) {
        if ($s -match '(?i)\\CurrentVersion\\(Policies\\Explorer\\)?Run(Once)?(Ex)?(["''\s\\]|$)') { & $say 'T1547.001' 'Confirmed' 'Adds a program that starts at every sign-in' }
        elseif ($s -match '(?i)\\Windows Defender\b') { & $say 'T1685' 'Confirmed' 'Changes Defender settings in the registry' }
        else { & $say 'T1112' 'Confirmed' 'Changes the registry' }
    }
    elseif ($p -eq 'reg' -and $a -match '(?i)^(save|export)\s+"?(HKLM|HKEY_LOCAL_MACHINE)\\(SAM|SECURITY|SYSTEM)"?(\s|$)') { & $say 'T1003.002' 'Confirmed' 'Saves the registry part that holds password hashes' }
    elseif ($p -eq 'reg' -and $a -match '(?i)^(delete|import)\b') { & $say 'T1112' 'Confirmed' 'Changes the registry' }
    elseif ($p -eq 'reg' -and $a -match '(?i)^query\b') { & $say 'T1012' 'Confirmed' 'Reads the registry' }

    # --- switching off defences and removing traces
    if (($p -eq 'netsh' -and $a -match '(?i)^(advfirewall\s+set\s+\w+\s+state\s+off|firewall\s+set\s+opmode\s+(mode=)?disable)') -or ((& $has 'Set-NetFirewallProfile') -and $s -match '(?i)-Enabled[\s:]+"?(\$?False|0)\b')) { & $say 'T1686.003' 'Confirmed' 'Turns the Windows firewall off' }
    elseif (($p -eq 'netsh' -and $a -match '(?i)^(adv)?firewall\b.*\b(add|delete)\b') -or (& $has 'New-NetFirewallRule|Remove-NetFirewallRule|Disable-NetFirewallRule')) { & $say 'T1686.003' 'Confirmed' 'Changes firewall rules' }
    if ((& $has 'Set-MpPreference') -and $s -match '(?i)-Disable\w+[\s:]+(\$?true|1)\b') { & $say 'T1685' 'Confirmed' 'Turns a Defender protection off' }
    elseif ((& $has 'Add-MpPreference|Set-MpPreference') -and $s -match '(?i)-Exclusion') { & $say 'T1685' 'Confirmed' 'Makes Defender skip something' }
    if (($p -eq 'wevtutil' -and $a -match '(?i)^(cl|clear-log)\b') -or (& $has 'Clear-EventLog')) { & $say 'T1685.005' 'Confirmed' 'Clears an event log' }
    if ($p -in 'del', 'erase' -or (& $has 'Remove-Item')) { & $say 'T1070.004' 'Confirmed' 'Deletes files' }
    if ($p -eq 'attrib' -and $a -match '(?i)\+[hs]') { & $say 'T1564.001' 'Confirmed' 'Hides a file' }
    if ($p -in 'icacls', 'takeown' -and ($p -eq 'takeown' -or $a -match '(?i)/(grant|deny|reset|setowner)\b')) { & $say 'T1222.001' 'Confirmed' 'Changes file permissions' }
    if (($p -eq 'vssadmin' -and $a -match '(?i)^delete\b') -or ($p -eq 'wmic' -and $a -match '(?i)^shadowcopy\s+delete') -or ($p -eq 'wbadmin' -and $a -match '(?i)^delete\b')) { & $say 'T1490' 'Confirmed' 'Deletes backups or shadow copies' }

    # --- passwords, archives, the rest
    if (($p -eq 'rundll32' -and $a -match '(?i)comsvcs(\.dll)?["'']?[\s,]+(#\+?24|MiniDump)') -or ($p -match '^procdump' -and $a -match '(?i)lsass') -or ($p -notin 'cmd', 'powershell', 'pwsh', 'echo', 'find', 'findstr' -and $s -match '(?i)sekurlsa::')) { & $say 'T1003.001' 'Confirmed' 'Reads passwords from the memory of LSASS' }
    if ($p -eq 'ntdsutil' -and $a -match '(?i)ifm|snapshot') { & $say 'T1003.003' 'Confirmed' 'Copies the domain password database' }
    $zip = if (& $has 'Compress-Archive') { $to = & $argument 'DestinationPath'; if ($to) { $to } else { ' ' } } elseif ($p -in '7z', '7za', 'rar', 'winrar' -and $a -match '(?i)^a\s+(?:-\S+\s+)*("[^"]+"|\S+)') { $Matches[1] } elseif ($p -eq 'makecab') { ' ' }
    if ($zip) {
        & $say 'T1560.001' 'Confirmed' 'Packs files into an archive' $zip
        if ($zip -match '(?i)\\(Temp|ProgramData|Users\\Public|PerfLogs)\\') { & $say 'T1074.001' 'Likely' 'Puts the archive in a shared or temporary folder, as if to collect it later' $zip }
    }
    if ($p -eq 'mshta' -and $a) { & $say 'T1218.005' 'Confirmed' 'Runs code through mshta' }
    if ($p -eq 'regsvr32' -and $a -match '(?i)/i:|scrobj') { & $say 'T1218.010' 'Confirmed' 'Runs code through regsvr32' }
    if ($p -eq 'rundll32' -and $a -match '(?i)javascript:|\\(Temp|ProgramData|Users)\\') { & $say 'T1218.011' 'Confirmed' 'Runs code through rundll32' }
    if (($p -eq 'shutdown' -and $a -match '(?i)(^|\s)[-/][rspg]\b') -or (& $has 'Restart-Computer|Stop-Computer')) { & $say 'T1529' 'Confirmed' 'Restarts or shuts down the computer' }
}

$evidence = New-Object 'Collections.Generic.List[object]'; $lastProof = @{}; $unmapped = New-Object 'Collections.Generic.List[object]'
$rowItems = @(@($web) + @($fromHost) + @($fromFiles) | Sort-Object Sort)
$errorsSeen = @($fromHost | Where-Object { $_.H.Action -eq 'POWERSHELL ERROR' })
$filesSeen = @(@($fromFiles | Where-Object { $_.F.Path } | ForEach-Object { [PSCustomObject]@{ Time = $_.F.Time; Path = $_.F.Path.ToLower(); Step = $_.Step; What = $_.F.Action; Item = $_ } }) +
    @($fromHost | Where-Object { $_.H.Action -eq 'HOST FILE CREATED' } | ForEach-Object { [PSCustomObject]@{ Time = $_.H.Time; Path = ($_.H.Details -replace '^.*? : [A-Za-z]:', '').ToLower(); Step = $_.Step; What = 'FILE CREATED'; Item = $_ } }))
$journalFrom = $null; if ($FileSystemPath -and $usnCsv -and $jReader -and $jReader.First) { $journalFrom = & $readTime $jReader.First; $journalTo = & $readTime $jReader.Last }
$potatoText = ''; foreach ($h in $hostRows) { if ($h.Basis -ne 'Time window only' -and "$($h.Full)" -match '(?i)\b([a-z]*potato|printspoofer)') { $potatoText = $Matches[1]; break } }
$rank = @{ Confirmed = 2; Likely = 1 }; $madeBy = @{}; $patchSteps = @{}; $notLogged = 'Ran, result not logged'

foreach ($item in $rowItems) {
    $row = $item.Row; $h = $item.H; $w = $item.W; $hits = New-Object 'Collections.Generic.List[object]'; $when = $null
    $add = { param($id, $level, $why, $result, $proof) $hits.Add([PSCustomObject]@{ Id = $id; Level = $level; Why = $why; Result = $result; Proof = $proof }) }
    if ($w) {
        $when = $w.Time; & $add 'T1190' 'Confirmed' 'The server compiled a page with the injected code of this request, so the code ran' 'Worked' "$($w.Row.IisLog)|$($w.Row.IisLine)|$($w.Row.CompiledFile)"
        $caps = "$($w.Row.Capabilities)" -split ', '
        if ($caps -contains 'COMMAND' -and -not $w.Root) { $id = @{ cmd = 'T1059.003'; powershell = 'T1059.001'; pwsh = 'T1059.001' }["$($w.Row.Details)" -replace '(?i)^Runs (?:[^,]*\\)?(\w+).*$', '$1']; if ($id) { & $add $id 'Confirmed' 'The injected code starts this program; the command itself is not logged' $notLogged } }
        if ($caps -contains 'CODE LOAD') { & $add 'T1620' 'Likely' 'The injected code loads other code in memory' $notLogged }
        if ($w.Row.Signs -match 'double-enc|overlong-uni') { & $add 'T1027' 'Confirmed' 'The URI used double or overlong encoding to bypass filters' 'Worked' }
        if ($w.Row.Signs -match 'suspect-ua')              { & $add 'T1071.001' 'Likely' 'The request used a scanner User-Agent associated with automated exploitation' $notLogged }
        if ($caps -contains 'FILE WRITE') { if (@($w.Files | Where-Object { $_ -match $scriptPage }).Count) { & $add 'T1505.003' 'Confirmed' 'The injected code writes a script page' $notLogged } else { & $add 'T1105' 'Likely' 'The injected code writes a file' $notLogged } }
        if ($caps -contains 'FILE READ' -and $w.Row.Payload -notmatch 'GetTempPath') { & $add 'T1005' 'Confirmed' 'The injected code sends back a file of the server' $notLogged; if (@($w.Files | Where-Object { $_ -match '(?i)(web|machine|applicationhost)\.config$' }).Count) { & $add 'T1552.001' 'Likely' 'That file often holds passwords' $notLogged } }
    }
    elseif ($h) {
        $when = $h.Time; $full = "$($h.Full)"; $isScript = $h.Action -eq 'HOST SCRIPT'; $patch = $false
        if ($isScript) { & $add 'T1059.001' 'Confirmed' 'PowerShell ran this script' $notLogged; $full = $full -replace '(?m)(^|\s)#[^\r\n]*', '$1' }
        elseif ($h.Action -match '^HOST COMMAND' -and $h.Process -match '(?i)\\cmd\.exe$') { & $add 'T1059.003' 'Confirmed' 'cmd.exe runs a command' $notLogged }
        elseif ($h.Action -match '^HOST COMMAND' -and $h.Process -match '(?i)\\(powershell|pwsh)\.exe$') { & $add 'T1059.001' 'Confirmed' 'PowerShell runs a command' $notLogged }
        if ($h.Action -match 'RAISED TO SYSTEM') {
            if ($potatoText) { & $add 'T1134.001' 'Confirmed' "A program started by the web server account runs as SYSTEM, after a command named $potatoText, a tool that borrows the SYSTEM token" 'Worked' } else { & $add 'T1134.001' 'Likely' 'A program started by the web server account runs as SYSTEM; the way is not logged' 'Worked' }
        }
        $defines = $isScript -and $full -match '(?i)\bfunction\s+[\w:-]+'
        $lowUser = $h.User -match '(?i)^IIS APPPOOL\\|\\(NETWORK|LOCAL) SERVICE$'
        foreach ($part in @(if ($full) { Get-CommandParts $full })) {
            if ($part.Program -in 'dism', 'wusa', 'expand' -and $part.Args -match '(?i)/add-package|\.(msu|cab)\b') { $patch = $true; $patchSteps["$($item.Step)"] = $h.Time }
            foreach ($t in @(Get-PartTechniques $part)) {
                $level = $t.Level; $why = $t.Why; $result = $notLogged
                if ($defines -and $level -eq 'Confirmed') { $level = 'Likely'; $why += ' (inside a script that defines functions, so it may not have been used)' }
                if ($t.Id -eq 'T1529' -and $patchSteps.ContainsKey("$($item.Step)") -and ($h.Time - $patchSteps["$($item.Step)"]).TotalMinutes -le 60) { $level = 'Likely'; $why += ', but an update was installed just before, which needs a restart' }
                if ($t.Target) {
                    $target = ($t.Target -replace '^[A-Za-z]:', '').ToLower()
                    if ($target -match '%|^\$env:') { $target = ($target -split '\\')[-1] }
                    $open = $target.Contains('$')      # a script variable, so the path is not known
                    $seen = @($filesSeen | Where-Object { $gap = ($_.Time - $h.Time).TotalSeconds; $gap -ge -2 -and $gap -le 120 -and $_.What -ne 'FILE DELETED' -and (-not $_.Step -or -not $item.Step -or $_.Step -eq $item.Step) -and $(if ($target.Contains('\') -and -not $_.Path.StartsWith('?')) { $_.Path -eq $target } else { ($_.Path -split '\\')[-1] -eq ($target -split '\\')[-1] }) })
                    $problem = @($errorsSeen | Where-Object { $_.Step -eq $item.Step -and $item.Step -and $_.H.Time -ge $h.Time -and ($_.H.Time - $h.Time).TotalSeconds -le 30 })
                    if ($seen.Count) {
                        $result = 'Worked'; $why += '; the file appeared on disk'
                        foreach ($x in $seen) {
                            if (-not $x.Item.F) { continue }
                            $key = "$($x.Item.F.Usn)|$($x.Path)"; if (-not $madeBy.ContainsKey($key)) { $madeBy[$key] = @{} }
                            if (-not $madeBy[$key].ContainsKey($t.Id) -or $rank[$madeBy[$key][$t.Id]] -lt $rank[$level]) { $madeBy[$key][$t.Id] = $level }
                        }
                    }
                    elseif ($problem.Count) { $result = 'Failed'; $why += "; PowerShell said: $(Get-Short $problem[0].H.Details 200)" }
                    elseif (-not $open -and $journalFrom -and $h.Time -ge $journalFrom -and $h.Time -le $journalTo) { $result = 'No new file seen'; $why += '; $J shows no new file, so it probably failed' }
                }
                elseif ($lowUser -and -not $part.Wrapped -and ($needsAdmin -contains $t.Id -or ($t.Id -eq 'T1547.001' -and $part.Text -match '(?i)HKLM|HKEY_LOCAL'))) { $result = 'Probably failed'; $why += "; this needs administrator rights, and it ran as $($h.User)" }
                & $add $t.Id $level $why $result (($part.Text -replace '\s+', ' ').ToLower())
            }
        }
        if ($isScript -and $full -match '(?i)FromBase64String\s*\(') { & $add 'T1140' 'Confirmed' 'The script turns base64 back into code or data' $notLogged }
        if ($isScript -and $full -match 'func_get_proc_address|(?-i:GetProcAddress)') {
            & $add 'T1106' 'Confirmed' 'The script looks up Windows API functions by itself' $notLogged
            if ($full -match 'func_get_delegate_type|GetDelegateForFunctionPointer') { & $add 'T1620' $(if ($full -match 'VirtualAlloc' -and $full -match 'GetDelegateForFunctionPointer') { 'Confirmed' } else { 'Likely' }) 'The script is built like a Cobalt Strike loader, which runs a program from memory' $notLogged }
        }
        $eventHit = switch -Regex ($h.Action) {
            '^LOG CLEARED' { 'T1685.005|Confirmed|An event log was cleared' }
            '^USER CREATED' { 'T1136.001|Confirmed|An account was created' }
            '^ADDED TO A GROUP' { 'T1098.007|Confirmed|An account was added to a group' }
            '^SCHEDULED TASK' { 'T1053.005|Confirmed|A scheduled task was created or changed' }
            '^SERVICE INSTALLED' { 'T1543.003|Confirmed|A service was installed' }
            '^ASP\.NET ERROR ON ATTACK PAGE' { if ("$($h.Event.Id)" -eq '1310') { 'T1190|Likely|ASP.NET could not compile the attack page, so this injected code did not run|Failed' } else { 'T1190|Likely|ASP.NET reported an error for the attack page; the code ran before this error|Ran, result not logged' } }
            '^DEFENDER' { if ("$($h.Event.Id)" -in '1116', '1117' -and "$($h.Details)$($h.Event.Xml)" -match '(?i)SuspVbBreakOut') { "T1190|Confirmed|Defender detected the VB break-out of this attack|$(if ("$($h.Event.Id)" -eq '1117') { 'Stopped by Defender' } else { 'Detected by Defender' })" } elseif ("$($h.Event.Id)" -eq '5001') { 'T1685|Confirmed|Defender protection was turned off' } elseif ("$($h.Event.Id)" -eq '5007') { 'T1685|Likely|Defender settings were changed' } }
            '^HOST EVENT \(Sysmon 13\)' { if ($h.Details -match '(?i)\\CurrentVersion\\Run(Once)?\\') { 'T1547.001|Confirmed|A program was added that starts at every sign-in' } }
        }
        foreach ($x in @($eventHit)) { if ($x) { $x = $x -split '\|'; & $add $x[0] $x[1] $x[2] $(if ($x.Count -gt 3) { $x[3] } else { 'Worked' }) } }
        if ($h.Action -match '^(HOST COMMAND|HOST SCRIPT|HAYABUSA ALERT)' -and $row.IPBasis -ne 'Time window only' -and -not @($hits | Where-Object { $_.Id -notin 'T1059.001', 'T1059.003' }).Count) {
            $unmapped.Add([PSCustomObject]@{ Row = $row; Time = $when; Why = $(if ($patch) { 'Installs a Windows update. ATT&CK has no technique for that.' } else { 'No rule fits. Look at it by hand.' }) })
        }
    }
    else {
        $f = $item.F; $when = $f.Time; $from = if ($f.Path) { $madeBy["$($f.Usn)|$($f.Path.ToLower())"] }
        if ($from) { foreach ($id in $from.Keys) { & $add $id $from[$id] '' '' 'part' } }
        if ($f.Path -and $f.Action -in 'FILE CREATED', 'FILE RENAMED') {
            $level = Test-FakeName $f.Path
            if ($level -and -not ($from -and $from.ContainsKey('T1036.005'))) { & $add 'T1036.005' $level 'A file has a Windows name outside the Windows folders' 'Worked' }
            if ($f.Action -eq 'FILE CREATED' -and -not $from) {
                if ($f.Path -match $scriptPage -and ((Test-WebFolder $f.Path) -or (-not $iisSettings -and $f.Path -notmatch '(?i)^\\(Windows|Users)\\'))) { & $add 'T1505.003' 'Likely' $(if (Test-WebFolder $f.Path) { 'A new script page appeared in the web folder' } else { 'A new script page appeared. The IIS settings were not collected, so it is not known if this is a web folder' }) 'Worked' }
                elseif ($f.Named -and $f.Own.Basis -eq 'Named in a command just after' -and $f.Path -match '(?i)\.(exe|dll|ps1|bat|vbs|js)$') { & $add 'T1105' 'Likely' 'A new program appeared, no logged command made it, and the next command uses it. Probably uploaded through a connection the attacker already had' 'Worked' }
            }
        }
    }

    $weak = $row.IPBasis -eq 'Time window only'
    # The same technique can be in one row more than once. The clearest one counts, and of those the one that worked.
    $best = @($hits | Group-Object Id | ForEach-Object { @($_.Group | Sort-Object { -$rank[$_.Level] }, { if ($_.Result -eq 'Worked') { 0 } elseif ($_.Result -eq $notLogged) { 2 } else { 1 } })[0] } | Sort-Object Id)
    # The state is in brackets: how sure the match is, and if the log shows that it failed.
    $row.MITRE = @($best | ForEach-Object { "$($_.Id) $(("$($attackNames[$_.Id])" -split '\|')[0]) [$(if ($weak) { 'Not tied to the attacker' } else { $_.Level })$(if ($_.Result -in 'No new file seen', 'Probably failed', 'Failed') { ", $($_.Result.ToLower())" })]" }) -join '; '
    foreach ($x in $best) {
        if ($x.Proof -eq 'part') { continue }
        # The same act can be in two rows, for example a command and the SYSTEM program it became.
        $same = "$($row.AttackerIPs)|$weak|$($x.Id)|$(if ($x.Proof) { $x.Proof } else { "$($row.EventLog)|$($row.EventRecordId)" })"; $old = $lastProof[$same]
        if ($old -and [Math]::Abs(($when - $old.Time).TotalSeconds) -le 5) { if ($x.Result -eq 'Worked' -and $old.Result -ne 'Worked') { $old.Result = 'Worked'; $old.Why = $x.Why }; continue }
        $proofItem = [PSCustomObject]@{ IPs = $row.AttackerIPs; Weak = $weak; Id = $x.Id; Level = $x.Level; Why = $x.Why; Result = $x.Result; Time = $when; Row = $row }
        $lastProof[$same] = $proofItem; $evidence.Add($proofItem)
    }
}

$resultOrder = 'Worked', $notLogged, 'No new file seen', 'Probably failed', 'Failed'
$newTechnique = { param($ips, $level, $id, $count, $result, $first, $last, $steps, $why, $row)
    $name = "$($attackNames[$id])" -split '\|'
    [PSCustomObject][ordered]@{
        AttackerIPs = $ips; Level = $level; Tactic = $name[1]; TechniqueId = $id; Technique = $name[0]; Count = $count; Result = $result
        FirstUtc = Format-Utc $first; LastUtc = Format-Utc $last; Steps = $steps; Why = ConvertTo-SafeText $why; ProofTimeUtc = $row.EventTimeUtc; Proof = Get-Short "$($row.Details)" 500
        ProofRecord = $(if ($row.Source -eq 'WEB') { "IIS log line $($row.IisLine)" } elseif ($row.Source -eq 'FILE') { "file record $($row.EventRecordId)" } else { "event $($row.EventId) record $($row.EventRecordId)" }); ProofLog = $(if ($row.Source -eq 'WEB') { $row.IisLog } else { $row.EventLog })
    }
}
$techniqueRows = @($evidence | Group-Object { "$($_.IPs)|$($_.Weak)|$($_.Id)" } | ForEach-Object {
    $all = @($_.Group | Sort-Object Time); $one = @($all | Sort-Object { -$rank[$_.Level] }, { [array]::IndexOf($resultOrder, $_.Result) }, Time)[0]
    $result = @(foreach ($r in $resultOrder) { $c = @($all | Where-Object { $_.Result -eq $r }).Count; if ($c) { "$r x$c" } }) -join '; '
    & $newTechnique $one.IPs $(if ($one.Weak) { 'Not tied to the attacker' } else { $one.Level }) $one.Id $all.Count $result $all[0].Time $all[-1].Time (@($all | ForEach-Object { $_.Row.Step } | Where-Object { $_ } | Select-Object -Unique) -join ', ') $one.Why $one.Row
})
$levelOrder = 'Confirmed', 'Likely', 'Not tied to the attacker'
$techniqueRows = @($techniqueRows | Sort-Object AttackerIPs, { [array]::IndexOf($levelOrder, $_.Level) }, FirstUtc, TechniqueId)
$mappedIds = @($techniqueRows | ForEach-Object { $_.TechniqueId } | Select-Object -Unique)
$hints = @{}      # what only a Hayabusa rule says. A tag describes the rule, not this case.
foreach ($a in $alerts) {
    if (-not $a.Target) { continue }
    foreach ($m in [regex]::Matches("$($a.Raw.MitreTags)", '(?i)\bT\d{4}(\.\d{3})?\b')) {
        $id = $m.Value.ToUpper(); if ($attackReplaced.ContainsKey($id)) { $id = $attackReplaced[$id] }
        if (@($mappedIds | Where-Object { $_ -eq $id -or $_ -like "$id.*" -or $id -like "$_.*" }).Count) { continue }
        if (-not $hints.ContainsKey($id)) { $hints[$id] = New-Object 'Collections.Generic.List[object]' }; $hints[$id].Add($a)
    }
}
$hintRows = @(foreach ($id in @($hints.Keys | Sort-Object)) {
    $list = @($hints[$id] | Sort-Object Time); $row = @($fromHost | Where-Object { $_.H -eq $list[0].Target })[0].Row
    & $newTechnique $row.AttackerIPs 'Hint' $id $list.Count '' $list[0].Time $list[-1].Time $row.Step "Only a Hayabusa rule says this: $(@($list | ForEach-Object { $_.Raw.RuleTitle } | Select-Object -Unique) -join '; ')" $row
})
foreach ($id in @($hints.Keys | Sort-Object)) {
    foreach ($t in @($hints[$id] | ForEach-Object { $_.Target } | Select-Object -Unique)) {
        $row = @($fromHost | Where-Object { $_.H -eq $t })[0].Row; if (-not $row) { continue }
        $row.MITRE = "$($row.MITRE)$(if ($row.MITRE) { '; ' })$("$id $(("$($attackNames[$id])" -split '\|')[0])".Trim()) [Hayabusa hint]"
    }
}
foreach ($x in $unmapped) { if (-not $x.Row.MITRE) { $x.Row.MITRE = '[Not mapped]' } }
$unmappedRows = @($unmapped | ForEach-Object { & $newTechnique $_.Row.AttackerIPs 'Not mapped' '' 1 '' $_.Time $_.Time $_.Row.Step $_.Why $_.Row })
$countOf = { param($level) @($techniqueRows | Where-Object { $_.Level -eq $level } | ForEach-Object { $_.TechniqueId } | Select-Object -Unique).Count }
$mitreLines = @("MITRE ATT&CK $attackVersion : $(& $countOf 'Confirmed') technique(s) confirmed, $(& $countOf 'Likely') likely; $(& $countOf 'Not tied to the attacker') seen but not tied to the attacker, $($hintRows.Count) only a Hayabusa hint, $($unmappedRows.Count) action(s) not mapped. Proof: MITRE_Techniques file.")
$counted = @($techniqueRows | Where-Object { $_.Level -in 'Confirmed', 'Likely' } | Group-Object AttackerIPs)
foreach ($g in @($counted | Select-Object -First 5)) {
    $mitreLines += "  * $(if ($g.Name) { $g.Name } else { 'IP not known' }):"
    foreach ($x in $g.Group) { $mitreLines += "      $($x.TechniqueId.PadRight(10))$($x.Level.PadRight(10)) $($x.Technique) [$($x.Tactic)]: $($x.Result)" }
}
if ($counted.Count -gt 5) { $mitreLines += "  * and $($counted.Count - 5) more IP(s), see the MITRE_Techniques file" }

# ---------- 5e. Attackers: one row per IP ----------
# Traits that several IPs share. They are shown, and the IPs are never merged.
$traits = [ordered]@{}
function Add-Trait([string]$Kind, [string]$Value, $Ips) {
    if (-not $Value) { return }
    if (-not $traits.Contains($Kind)) { $traits[$Kind] = @{} }
    if (-not $traits[$Kind].ContainsKey($Value)) { $traits[$Kind][$Value] = New-Object 'Collections.Generic.SortedSet[string]' }
    foreach ($ip in $Ips) { [void]$traits[$Kind][$Value].Add($ip) }
}
$hideNames = { param($text, $id) if ($id) { $text = $text -replace [regex]::Escape($id), '*' }; if ($reNames) { $text = $text -replace $reNames, '*' }; $text }
foreach ($a in $attackers.Values) { foreach ($q in $a.Requests) { Add-Trait 'same request ID' $q.Id $a.IP } }
foreach ($root in $roots) {
    if ($root.Basis -eq 'Time window only') { continue }
    foreach ($ip in $root.IPs) { if ($attackers.ContainsKey($ip)) { $attackers[$ip].Roots += $root } }
    if ($root.IPs.Count -eq 1) { Add-Trait 'same command' (& $hideNames $root.Line '') $root.IPs }
    if ($root.Basis -like 'Sent by one IP*') { Add-Trait 'one sent a command, the other read its output' "$($root.Time.Ticks)" $root.IPs }
}
foreach ($w in $webRows) {
    if ($w.IPs.Count -ne 1) { continue }
    Add-Trait 'same injected code' (& $hideNames $w.Row.Payload $w.Row.RequestId) $w.IPs
    foreach ($name in $w.Files) { Add-Trait 'same file name' $name $w.IPs }
}
foreach ($a in $attackers.Values) { foreach ($q in $a.Requests) { if ($q.UserAgent -ne '-') { Add-Trait 'same user agent (weak)' $q.UserAgent $a.IP } } }
$alike = @{}; foreach ($ip in $attackers.Keys) { $alike[$ip] = New-Object 'Collections.Generic.List[string]' }
foreach ($kind in $traits.Keys) {
    $others = @{}
    foreach ($set in $traits[$kind].Values) {
        if ($set.Count -lt 2) { continue }
        $some = @($set | Select-Object -First 11)
        foreach ($ip in $set) {
            if (-not $others.ContainsKey($ip)) { $others[$ip] = [PSCustomObject]@{ Names = New-Object 'Collections.Generic.SortedSet[string]'; Count = 0 } }
            foreach ($o in $some) { if ($o -ne $ip) { [void]$others[$ip].Names.Add($o) } }
            $others[$ip].Count = [Math]::Max($others[$ip].Count, $set.Count)
        }
    }
    foreach ($ip in $others.Keys) {
        $o = $others[$ip]; $total = [Math]::Max($o.Count, $o.Names.Count + 1)
        if ($alike.ContainsKey($ip)) { $alike[$ip].Add("$kind ($total IPs): $(@($o.Names | Select-Object -First 10) -join ', ')$(if ($total -gt 11) { ', ...' })") }
    }
}
foreach ($x in $found) {      # for example one attacker's command downloading from the other's address
    if (-not $x.Root -or $x.Root.IPs.Count -ne 1 -or $x.Root.Basis -eq 'Time window only') { continue }
    $from1 = $x.Root.IPs[0]
    foreach ($ip in $x.Named) { $text = "a command of this IP names this IP: $ip"; if ($ip -ne $from1 -and $alike.ContainsKey($from1) -and -not $alike[$from1].Contains($text)) { $alike[$from1].Add($text) } }
}
foreach ($a in $attackers.Values) {
    foreach ($level in @(5, 'Commands ran', $false), @(6, 'Commands ran as SYSTEM', $true)) {
        $hit = @($a.Roots | Where-Object { -not $level[2] -or $_.IsSystem })
        if (-not $hit.Count) { continue }
        if (@($hit | Where-Object { $_.IPs.Count -eq 1 }).Count) { $a.Rank = $level[0]; $a.Result = $level[1] }
        elseif ($a.Rank -lt 5) { $a.Rank = 4.5; $a.Result = "$($level[1] -replace 'ran', 'may have run') (other IPs fit too)" }
    }
}
$attackerRows = @($attackers.Values | Sort-Object @{ Expression = 'Rank'; Descending = $true }, First, IP | ForEach-Object {
    $a = $_; $seenAt = $firstSeen[$a.IP]; $agents = @($a.Requests | ForEach-Object { $_.UserAgent } | Where-Object { $_ } | Select-Object -Unique)
    [PSCustomObject][ordered]@{
        IP = $a.IP; Result = $a.Result; FirstAttackUtc = Format-Utc $a.First; LastAttackUtc = Format-Utc $a.Last; AttackRequests = $a.Requests.Count
        StatusCodes = @($a.Requests | Group-Object Status | Sort-Object Name | ForEach-Object { "$($_.Name) x$($_.Count)" }) -join ', '
        PagesRun = @($a.Rows | Where-Object { $_.IPs.Count -eq 1 }).Count
        Commands = @($a.Roots | Where-Object { $_.IPs.Count -eq 1 }).Count; SharedCommands = @($a.Roots | Where-Object { $_.IPs.Count -gt 1 }).Count; FilesCreated = [int]$createdBy[$a.IP]
        FirstSeenUtc = $seenAt.Time; RequestsBeforeAttack = $seenAt.Before; SimilarTo = $alike[$a.IP] -join '; '
        UserAgents = ConvertTo-SafeText ((@($agents | Select-Object -First 5) -join ' | ') + $(if ($agents.Count -gt 5) { " | ... $($agents.Count) in total" }))
    }
})

# ---------- 6. Save ----------
[void][IO.Directory]::CreateDirectory($OutputDir)
function Save-Rows($Rows, [string]$Name) {
    $path = Join-Path $OutputDir "$Name.$($Format.ToLower())"
    if ($Format -eq 'JSON') { [IO.File]::WriteAllText($path, $(if ($Rows.Count) { ConvertTo-Json -InputObject @($Rows) -Depth 4 } else { '[]' })) }
    elseif ($Rows.Count) {
        # A spreadsheet treats a cell that starts with =, +, @ or - as a formula. Clean every text cell here, at the
        # boundary, so no output field can slip through. JSON keeps its typed values, so it is written unchanged.
        $safe = @(foreach ($row in $Rows) {
            $copy = [ordered]@{}
            foreach ($p in $row.PSObject.Properties) { $copy[$p.Name] = if ($p.Value -is [string]) { ConvertTo-SafeText $p.Value } else { $p.Value } }
            [PSCustomObject]$copy
        })
        $safe | Export-Csv -LiteralPath $path -NoTypeInformation -Encoding UTF8
    }
    else { [IO.File]::WriteAllText($path, "No results`r`n") }
}
foreach ($old in 'Host_Events', 'Hayabusa_Alerts', 'File_History') { foreach ($ext in 'csv', 'json') { $oldFile = Join-Path $OutputDir "$old.$ext"; if ([IO.File]::Exists($oldFile)) { [IO.File]::Delete($oldFile) } } }      # from an earlier run into the same folder
# The record and line numbers are needed above, and are in Host_Events, MITRE_Techniques and Unmatched_Requests. Fields that IIS does not log stay out.
$dropped = @('IisLine', 'EventRecordId') + @(if (-not @($combined | Where-Object { $_.ExtraLogFields }).Count) { 'ExtraLogFields' })
$combined = @($combined | Select-Object -Property * -ExcludeProperty $dropped)
if ($unmatched.Count -and -not @($unmatched | Where-Object { $_.ExtraLogFields }).Count) { $unmatched = @($unmatched | Select-Object -Property * -ExcludeProperty ExtraLogFields) }
$withHash = @($combined | Where-Object { $_.FileSHA1 })
Save-Rows $combined 'Timeline'
Save-Rows $attackerRows 'Attackers'
Save-Rows (@($techniqueRows) + @($hintRows) + @($unmappedRows)) 'MITRE_Techniques'
# One timeline per IP, with its own step numbers.
$byIp = Join-Path $OutputDir 'By_IP'
if ([IO.Directory]::Exists($byIp)) { Get-ChildItem -LiteralPath $byIp -File | Where-Object { $_.Name -match '^Timeline_.+\.(csv|json)$' } | Remove-Item -Force }      # from an earlier run
$rowsOfIp = @{}
foreach ($row in $combined) { foreach ($ip in @($row.AttackerIPs -split ', ' | Where-Object { $_ })) { if (-not $rowsOfIp.ContainsKey($ip)) { $rowsOfIp[$ip] = New-Object 'Collections.Generic.List[object]' }; $rowsOfIp[$ip].Add($row) } }
if ($rowsOfIp.Count -gt 1) {
    [void][IO.Directory]::CreateDirectory($byIp)
    foreach ($ip in $rowsOfIp.Keys) {
        $number = @{}
        $rows = @($rowsOfIp[$ip] | ForEach-Object {
            $copy = $_.PSObject.Copy()
            if ($copy.Step) { if (-not $number.ContainsKey($copy.Step)) { $number[$copy.Step] = $number.Count + 1 }; $copy.Step = $number[$copy.Step] }
            $copy
        })
        Save-Rows $rows ('By_IP\Timeline_' + ($ip -replace '[^\w.]', '-'))
    }
}
Save-Rows $unmatched 'Unmatched_Requests'
Save-Rows $allFiles 'All_Compiled_Files'
if ($EventLogPath) { Save-Rows $hostEvents 'Host_Events' }
if ($HayabusaPath) { Save-Rows $alertRows 'Hayabusa_Alerts' }
if ($FileSystemPath) { Save-Rows $fileHistory 'File_History' }

$summary = @(
    "NemesIIS Hunter v4.0 - run $(Format-Utc (Get-Date).ToUniversalTime()) UTC"
    "Compiled folder     : $CompiledPath"
    "Skipped by choice   : $(if ($skipped.Count) { ($skipped -join ', ') + '. Nothing found in a skipped source proves nothing.' } else { '-' })"
    "IIS logs            : $(if ($IisLogPath) { $IisLogPath } else { '(skipped)' })"
    "HTTPERR logs        : $(if ($HttpErrPath) { $HttpErrPath } else { '(skipped)' })"
    "Files               : $($files.Count) read, $($injected.Count) with injected content"
    "Matches             : $($byMatch -join ', ')"
    "Unmatched requests  : $($unmatched.Count)"
    "First / last (UTC)  : $(if ($times.Count) { "$($times[0]) / $($times[-1])" } else { '-' })"
    "Attackers           : $($attackerRows.Count) IP(s) tried, $(@($attackers.Values | Where-Object { $_.Rank -ge 5 }).Count) ran commands"
) + @($attackerRows | Select-Object -First 10 | ForEach-Object { "  * $($_.IP): $($_.Result), $($_.FirstAttackUtc) to $($_.LastAttackUtc), $($_.AttackRequests) attack requests, $($_.Commands) commands$(if ($_.SharedCommands) { " and $($_.SharedCommands) shared with other IPs" })" }) + $mitreLines + @(
    "Source IPs          : $(if ($ips.Count) { $ips -join ', ' } else { '-' })"
    "Attacker IP in IIS  : $(if ($firstSeen.Count) { @($firstSeen.Keys | Sort-Object { $firstSeen[$_].Time } | Select-Object -First 10 | ForEach-Object { $x = $firstSeen[$_]; "$_ first seen $($x.Time) ($($x.Log) line $($x.Line)), $($x.Before) of $($x.Total) requests came before its first attack request" }) -join '; ' } else { '-' })"
    "File time offset    : $offset seconds added; median gap in exact matches: $(if ($null -ne $measured) { "$measured s" } else { 'not measured' })"
    "Event logs          : $(if ($EventLogPath) { "$EventLogPath ($EventScan)" } else { '(skipped)' })"
    "Event findings      : $(if ($hostEvents.Count) { @($hostEvents | Group-Object Finding | Sort-Object Count -Descending | ForEach-Object { "$($_.Name) $($_.Count)" }) -join ', ' } else { '-' })"
    "Timeline rows       : $($web.Count) web, $($fromHost.Count) host, $($fromFiles.Count) file (all $($hostEvents.Count) host findings are in Host_Events)"
    "Before the attack   : $(if ($leftOut.Count) { "$($leftOut.Count) finding(s) not in the Timeline: $(@($leftOut | Group-Object Action | Sort-Object Name | ForEach-Object { "$($_.Name) $($_.Count)" }) -join ', '). First: $(Format-Utc $leftOut[0].Time). See Host_Events." } else { '-' })"
    "Between attacks     : $(if ($between.Count) { "$($between.Count) finding(s) outside every attacker's time window, not in the Timeline. See Host_Events." } else { '-' })"
    "Hayabusa            : $alertNote$(if ($alerts.Count) { "; $(@($alerts | Group-Object Level | ForEach-Object { "$($_.Name) $($_.Count)" }) -join ', '); $(@($alerts | Group-Object Relation | ForEach-Object { "$($_.Name) $($_.Count)" }) -join ', ')" })"
    "File system         : $fileNote"
    "File hashes         : $($withHash.Count) timeline row(s) have a SHA1: $(@($withHash | Where-Object { $_.FileSHA1Source -match 'Sysmon event' }).Count) from Sysmon, $(@($withHash | Where-Object { $_.FileSHA1Source -match 'Amcache' }).Count) from Amcache. Amcache: $amcacheNote"
    "Settings            : MaxGapSeconds=$MaxGapSeconds"
    "Notes               : $($notes.Count)"
) + @($notes | ForEach-Object { "  * $_" }) + @("Warnings            : $($warnings.Count)") + @($warnings | ForEach-Object { "  - $_" })
[IO.File]::WriteAllLines((Join-Path $OutputDir 'Summary.txt'), [string[]]$summary)
$logFile = Join-Path $OutputDir 'Run_Log.txt'
if ($Quiet) { [IO.File]::WriteAllLines($logFile, [string[]]$runLog) } elseif ([IO.File]::Exists($logFile)) { [IO.File]::Delete($logFile) }      # from an earlier run

if (-not $Quiet) {
    Write-Host "`n========== TIMELINE (UTC) ==========" -ForegroundColor Green
    $show = @('Step', 'EventTimeUtc') + @(if ($rowsOfIp.Count -gt 1) { 'AttackerIPs' }) + @('Source', 'Action', @{ Name = 'MITRE'; Expression = { @([regex]::Matches("$($_.MITRE)", 'T\d{4}(\.\d{3})?') | ForEach-Object { $_.Value }) -join ',' } }, 'User', 'Details')
    if ($combined.Count) { $combined | Format-Table $show -AutoSize | Out-String -Width 200 | Write-Host }
    else { Write-Host 'No injected .compiled files found.' }
    if ($EventLogPath) {
        Write-Host "`n========== EVENT LOGS: HIGH AND MEDIUM (UTC) ==========" -ForegroundColor Green
        $top = @($hostEvents | Where-Object { $_.Strength -ne 'Low' })
        foreach ($h in @($top | Select-Object -First 200)) {
            Write-Host "[$($h.TimeUtc)] $($h.Finding)  $(($h.Process -split '\\')[-1])  (event $($h.EventId))$(if ($h.LinkedTo) { "  ->  $($h.LinkedTo), by $($h.LinkedBy)" })" -ForegroundColor Cyan
            if ($h.CommandLine) { Write-Host "    $($h.CommandLine)" }
        }
        if ($top.Count -gt 200) { Write-Host "... and $($top.Count - 200) more in the Host_Events file." }
        if (-not $top.Count) { Write-Host 'None. Check the warnings below before treating this as a clean result.' }
    }
}
Write-Host "`n========== SUMMARY ==========" -ForegroundColor Green
$summary | Write-Host
Write-Host "`n[+] Saved to: $OutputDir" -ForegroundColor Green
