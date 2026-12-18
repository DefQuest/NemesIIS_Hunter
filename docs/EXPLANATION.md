# How NemesIIS Hunter works

A walk through `NemesIIS_Hunter.ps1` (v4.0, about 2560 lines), in the order the script runs.
`NemesIIS_Hunter.ps1:224` means "file `NemesIIS_Hunter.ps1`, line 196".
Line numbers are for v4.0 as published; if you edit the script they will move.

You do not need this page to **use** the tool. See [USAGE.md](USAGE.md) for that.

Words used here:

- **IIS**: Microsoft's web server. **W3C log**: its text log, one line per request.
- **`.compiled` file**: ASP.NET leaves one for each page it compiles. The attack makes the
  server compile a page with attacker code inside, so the file holds that code.
- **Evidence is data, not instructions.** Everything the tool reads comes from a
  possibly hostile server, so text is cleaned before it is written out (section 14).

## 1. The big picture

```mermaid
flowchart TD
    A[0. Find the evidence folders] --> B[1. Read .compiled files]
    A --> C[2. Read IIS logs, score requests]
    B --> D[3. Match each file to a request<br/>exact ID, clock check, time]
    C --> D
    D --> E[4. Attacker IPs and time windows]
    E --> F[5. Event logs]
    E --> G[5b. Hayabusa alerts]
    F --> H[5e1/5f. SHA1 and file history]
    G --> I
    H --> I[5c/5d. Steps and one timeline]
    I --> J[5g. MITRE ATT&CK tags]
    J --> K[5e. Attackers table]
    K --> L[6. Save files and summary]
```

The stage numbers (0, 1, 2, 3a-3c, 4, 5, 5b-5g, 6) are the ones written in the script's
own `# ---------- ... ----------` comments. Search for them to jump around.

## 2. Parameters and help

- `param(...)`: `NemesIIS_Hunter.ps1:147`. All the options. `-Path` is the main one;
  `-CompiledPath`, `-IisLogPath`, `-EventLogPath`, `-HayabusaPath`, `-FileSystemPath`,
  `-AmcachePath`, `-ToolsPath` override auto-discovery. `-MaxGapSeconds` is limited to 0-3600
  by `[ValidateRange]` (`:162`). `-Help` has the alias `-h` (`:165`).
- Helpers: `Show-Step` (`:176`, prints progress, or writes it to `Run_Log.txt` with `-Quiet`),
  `Add-Warning` (`:182`, adds to the warnings that end up in `Summary.txt`),
  `ConvertTo-CleanPath` (`:187`, trims quotes and spaces), `Format-Utc` (`:189`).
- Skip switches: `-NoIisLogs`, `-NoEventLogs`, `-NoSysmon`, `-NoHayabusa`, `-NoMft`,
  `-NoAmcache`. Each one turns off that source for the run only (its path becomes `none`, or
  `-NoEventLogs` sets `EventScan` to `None`). A skip switch together with a path or setting
  for the same source is an error, checked in one loop before the mode checks.
- `Show-Usage`: `:350`. The text of `-Help`. Run with no argument, the script prints it and
  stops (`:415`).
- Input checks: `:420`. `-Mode`, `-Format`, `-EventScan` must be one of their allowed words,
  else it prints an error and returns. Defaults: `Mode=Full`, `Format=CSV`,
  `EventScan=Aggressive` (`:440`-`:442`).

## 3. Auto-discovery of the evidence folders (stage 0)

`NemesIIS_Hunter.ps1:456`-`:616`.

```mermaid
flowchart LR
    P[-Path given?] -->|yes| S[search inside it]
    P -->|no| T[current folder, script folder, Desktop<br/>never a whole drive or profile]
    S --> U{Temporary ASP.NET Files<br/>with .compiled?}
    T --> U
    U -->|none| X[stop with a message]
    U -->|several collections| Y[stop and list them]
    U -->|one| V[area = the Windows base folder]
    V --> W[IIS logs, event logs, tools, MFT, Amcache]
```

- `Get-Folders` (`:457`) finds folders by name; `Get-WindowsBase` (`:458`) cuts the path at
  `\Windows\Microsoft.NET` to know the root of the collection (`$area`).
- The tool first looks for `Windows\Microsoft.NET` directly in `-Path` or in `-Path\C`
  (`:476`), then falls back to a recursive search. It insists on at least one `.compiled`
  file in the folder (`:477`-`:480`).
- IIS settings (`applicationHost.config`, `:497`-`:505`) give extra web folders
  (`physicalPath=`) and log folders (`<logFile directory=`). `$webFolders` is later used by
  `Test-WebFolder` (`:322`).
- HTTP.sys error logs: `Windows\System32\LogFiles\HTTPERR` of the same collection, if it exists (or `-HttpErrPath`). Their `httperr*.log` files are read with the IIS logs, and every request in them is marked refused.
- IIS logs: `inetpub\logs\LogFiles`, else the folder in the IIS settings, else any `W3SVC*`
  folder (`:507`-`:510`). Event logs: `Windows\System32\winevt\Logs`, else any `.evtx`
  (`:515`-`:514`). If none or several are found, it adds a warning and asks for the right folder.
- Hayabusa (`:523`-`:536`) is only taken from trusted places: next to the script, the
  Desktop, `PATH` or `-ToolsPath`, and **never** from inside the evidence
  (`:532`-`:533`). It also needs a `rules` folder beside it.
- `Find-Tool` (`:538`) does the same for `MFTECmd.exe` and `AmcacheParser.exe` (`:546`-`:575`).
- `-HayabusaPath none`, `-FileSystemPath none`, `-AmcachePath none` and `-EventScan None` skip
  that part.

## 4. The regex and scoring engine

`NemesIIS_Hunter.ps1:210`-`:264`. This is how a web request becomes a score.

### Fast filter

`$fastFilter` (`:216`) is one compiled regex that is checked **first**, on the whole log line
(`:681`). It matches only words found in this attack: `%25xx`, `...`, `WinSxS`,
`aspnet_webadmin`, Unicode line breaks and quotes, `Shared Sub`, `End Sub`, `Process.Start`,
`HttpContext`. A line that does not match is dropped at once, so millions of normal lines
cost almost nothing.

Beware: the fast filter is a gate. A request that would only score on a user agent or HTTP
verb (see below) will not pass this gate unless it also has one of those words.

### URI score: `Get-UriScore`

`NemesIIS_Hunter.ps1:224`. It adds points for each sign found in the **decoded** URI:

| Sign | Points | Rule |
|---|---|---|
| `dot-segments` (`/.../`) | 3 | `$reDots` (`:213`) |
| `WinSxS` | 3 | path traversal into the WinSxS folder |
| `aspnet_webadmin` | 2 | the WebAdminManager component |
| `unicode-line-break` | 3 | `$reLineSep` (`:211`): U+0085, U+2028, U+2029 split the VB code lines |
| `unicode-quote` | 1 | `$reQuotes` (`:212`) |
| `vb-code` | 3 | `$reVbCode` (`:214`): `Shared Sub`, `Process.Start`, ... |
| `cookieless-X` | 1 | `/(X(` session URLs |
| `long-path` | 1 | 150 characters or more |
| `double-enc` | 3 | `%25xx`: a byte encoded twice (`$reDoubleEnc`, `:217`) |
| `overlong-uni` | 3 | `%C0%AF` style overlong UTF-8 (`$reOverlongUni`, `:218`) |
| `cmd-in-query` | 2 | `cmd`, `powershell`, `certutil`, `whoami`, ... followed by `=&+%/` (`$reCmdInQuery`, `:219`) |

The comment above it (`:223`) gives the scale: **3 = suspicious, 5 or more = attack**.
Session URLs and long URLs alone never reach 3.

The URI is first decoded by `ConvertFrom-PercentEncoding` (`:201`), which also handles
`%uXXXX`. That is why `%E2%80%A8` (U+2028) can be seen.

### Request-level scoring

`NemesIIS_Hunter.ps1:693`-`:702`, in the IIS reader. After `Get-UriScore`, three more
checks use other log columns:

| Sign | Points | Rule |
|---|---|---|
| `suspect-ua` | 2 | `cs(User-Agent)` matches `$reSuspectUA` (`:220`): sqlmap, nikto, nmap, nuclei, gobuster, `curl/0-7`, `python-requests`, ... |
| `weird-verb` | 2 | `cs-method` is not in the normal list (`$reWeirdVerb`, `:221`) |
| `5xx` | 1 | status starts with 5 |

A request is kept only if its total reaches 3 (`:702`). In the later output, a request with
score 5 or more is `Attack`, else `Suspicious` (`:812`).

### Payload description: `Get-PayloadInfo`

`NemesIIS_Hunter.ps1:241`. Looks at the VB code inside a `.compiled` file and names what it
does: `COMMAND` (runs a program, with the header it reads arguments from), `CODE LOAD`,
`FILE WRITE`, `NETWORK`, `FILE READ`, `CHECK` (prints a test text), or `UNCLASSIFIED`. The
first one found becomes the `Action` column.

### "What is normal on a Windows web server"

`NemesIIS_Hunter.ps1:267`-`:322`. Lists of things that are normal, so they are not flagged.
A name alone proves nothing, so each check wants the full path, the parent and the
command line to fit:

| Function | Line | Says "normal" for |
|---|---|---|
| `Test-WebServer` | `:271` | `w3wp.exe` in `inetsrv` |
| `Test-Helper` | `:274` | `csc.exe`/`vbc.exe`/`cvtres.exe`/`conhost.exe` started by ASP.NET or PowerShell |
| `Test-DismHost` | `:283` | DISM's random-folder `DismHost.exe` |
| `Get-NormalFile` | `:289` | files that ASP.NET, PowerShell and .NET make themselves |
| `Test-BuiltInScript` | `:300` | script text PowerShell runs by itself (must match to the end) |
| `Test-FakeName` | `:309` | the opposite: a Windows name in the wrong folder. `Confirmed` or `Likely` |
| `Test-WebFolder` | `:322` | a path inside a web folder |

## 5. The IIS log parser (stage 2)

HTTPERR files use the same parser, since their columns have the same names (`c-ip`, `cs-method`, `cs-uri`, `sc-status`). A request from them is marked **refused**: HTTP.sys turned it away before ASP.NET, so it never ran. It is not matched to a `.compiled` file, never shown in the timeline, and it is listed in `Unmatched_Requests` with the note "Refused by HTTP.sys, never reached ASP.NET". Its IP still counts, so an IP with only refused requests is "Tried only".


`NemesIIS_Hunter.ps1:649`-`:716`.

1. Every `*.log` under the log folder is opened for reading with sharing allowed
   (`FileShare ReadWrite, Delete`, `:664`), so a log still in use can be read.
2. A line starting with `#Fields:` defines the columns (`:671`-`:675`). IIS writes a new
   header when it restarts or the fields change, so `$cols` is replaced each time.
3. Lines before any `#Fields:` header are counted and a warning is written (`:680`, `:717`).
4. `$fastFilter` runs on the raw line (`:681`). Only then is it split on spaces.
5. `$whole` (`:684`) is true if the column count matches the header. If not, the line is
   **damaged**: it is kept as raw text, without guessing columns (`:690`), and a warning is
   written (`:718`).
6. URI = `cs-uri-stem` (or `cs-uri`) + `?` + `cs-uri-query` (`:687`-`:690`).
7. Score as in section 4. Kept requests become objects with Time, IP, method, status,
   user agent, URI, any extra columns (such as `X-Forwarded-For` fields), the score and
   signs, the log file and line number, and the **request ID** (`Id`).
8. The request ID comes from `$reUrlId` (`:215`): the text after a `'` in a cookieless
   session path, 6-64 letters and digits, followed by `/`. This is the tie to the
   `.compiled` file.

## 6. The `.compiled` file analysis (stages 1 and 3)

### Reading the files: `NemesIIS_Hunter.ps1:620`-`:645`

For each `*.compiled` file the tool computes a SHA-256 and reads the text, then decodes it
(HTML entities, then percent encoding). It marks it `Suspicious` (`:631`) if it has a
Unicode line break, VB code, or dot-segments together with `WinSxS`/`aspnet_webadmin`.
The payload is the text between `Shared Sub New` and `End Sub` (`:634`), or the
`virtualPath="..."` value if that is not found. It also keeps a set of all words of 6-64
characters (`:637`) and whether the file contains a request ID.

### Matching a file to a request

```mermaid
flowchart TD
    F[injected .compiled file] --> A{its words contain<br/>a request ID from the IIS log?}
    A -->|yes| E[Exact]
    A -->|no| T{a request within<br/>-early .. MaxGapSeconds?}
    T -->|exactly one both ways| PR[Probable]
    T -->|several| AM[Ambiguous]
    T -->|none| N[None]
```

- **3a, exact** (`:726`): the first request (by time) whose ID is among the file's words.
  Two files sharing one request gets a warning (`:743`).
- **3b, clock check** (`:745`): with at least 3 exact matches, the median gap between the
  request time and the file time is measured. If the clocks differ by 60 seconds or more,
  the offset is rounded to whole minutes and applied (`:754`-`:751`), with a warning. You can
  force it with `-FileTimeOffsetHours`. If 8 or more files all have times that are multiples of
  2 seconds, the copy rounded the times and the tool warns (`:759`-`:760`).
- **3c, time match** (`:762`): for files without an exact match, each request that is
  unused and not carrying a different ID (`:766`) is a candidate if it falls between
  `-early` (1 or 2 seconds before) and `-MaxGapSeconds` (default 5) after the file time. Pairs
  are used closest first, each request once. One candidate both ways is `Probable`,
  otherwise `Ambiguous` (`:783`-`:784`).

### The output rows (stage 4)

`NemesIIS_Hunter.ps1:787`-`:837`. Builds `$timeline` (one row per injected file plus **Repeat**
rows: the same request ID sent again, even by another IP, `:804`-`:810`), `$unmatched`
(suspicious requests with no file) and `$allFiles`.

## 7. Attacker IPs and time windows

`NemesIIS_Hunter.ps1:826`-`:899`.

- One `$attackers` entry per IP with a request that was used or scored 5 or more (`:829`).
- `$firstSeen` (`:841`): reads the logs again to find the very first request of each attacker
  IP, normal-looking ones too, to show activity before the attack.
- `Rank` (`:880`-`:876`) says how far the IP got:
  4 `Code ran`, 3 `Code may have run (other IPs fit too)`, 2 `May have worked` (some 2xx
  answer), 1 `Tried only`. Later (`:2526`-`:2520`) the event logs can raise it to 5
  `Commands ran` or 6 `Commands ran as SYSTEM` (4.5 when other IPs fit too).
- `$windows` (`:885`): time ranges of IPs with rank 2 or more. Rank 1 IPs are noise and
  ignored, unless nothing else is left (`:889`).
- The search margin around each window: 60 minutes before and 360 after with
  `-EventScan Aggressive`; 2 and 10 with `Lightweight` (`:891`-`:892`).
- `Get-WindowOwner` (`:895`): whose window an event falls in. An IP still sending requests
  wins over one that had stopped.

## 8. Event logs and Hayabusa correlation

### Event logs (stage 5): `NemesIIS_Hunter.ps1:907`-`:1511`

- `Read-EventXml` (`:908`) reads one `.evtx` (or an Event Viewer XML export) with
  `EventLogReader`. The result is XML text.
- **A copied log can be a trap** (comment at `:925`): Windows can show a log as empty
  without an error, and opening it **changes** the file. So the C# code in `$evtxCode`
  (`:928`) first checks each log with plain file reading. If something is wrong, the
  records are copied into a new valid temporary log and only that is opened.
- Only the logs and events that matter are read. With `Aggressive`, all logs in the windows.
  With `Lightweight`, only Security 4688 and Sysmon 1, 3, 11 (`:1204`).
  Sysmon queries: `EventID=1 or 3 or 11` (process start, network connect, file create, `:1184`).
- `Get-DecodedCommand` (`:1057`) shows the readable form of `-EncodedCommand`.
- Security 4688 and Sysmon 1 for the same process are paired, and the Sysmon one (more
  detail) is handled first (`:1213`).
- A process is "from the web" if its parent is `w3wp.exe` or its parent already was
  (`:1269`). Those chains are the `$roots`: the commands the web server started.
- Normal helpers are removed using the checks in section 4 (`:1270`).
- A Sysmon file-create (11) becomes `HOST FILE CREATED` unless `Get-NormalFile` knows it (`:1391`).
- Each event is tied to an IP and gets an `IPBasis`: from the request itself, from a command's
  output being read, the only IP that fits the time, the IP named in the event, or just
  `Time window only` (weak).
- A warning is written if no Sysmon log is found (`:1118`).

- Three more event rules, all in the `$eventHit` switch of the timeline step:
  - Defender 1116 or 1117 with `SuspVbBreakOut`: T1190, `Confirmed`, "detected" or "stopped"
    by Defender. Other Defender events are unchanged.
  - Application 1309 or 1310 whose text names the ASP.NET system folders (WinSxS,
    aspnet_webadmin): T1190, `Likely`. The result is `Failed` for 1310 and "not logged" for 1309.
    This rule is checked before the attacker-IP rule, so an event that names an IP still counts here.
  - Windows PowerShell 400 whose `HostApplication` runs `iex`/`Invoke-Expression` with a
    downloader and an http(s) URL: `HOST COMMAND` with T1059.001 and T1105. Without an attacker
    IP in the event, it is "Not tied to the attacker".

### Hayabusa (stage 5b): `NemesIIS_Hunter.ps1:1517`-`:1699`

- `Read-HayabusaFile` (`:1536`) reads Hayabusa's CSV or JSON output. If you give a program, it
  is run with `csv-timeline` (or `dfir-timeline` in newer versions, `:1579`) on the event logs.
- Only rules of **medium and above** are used (header comment, `:56`). An alert is attached
  to the event that fired it or to one it caused.
- The tags of a Hayabusa rule are **not** counted as proof of a technique. They produce a
  `Hayabusa hint` only (section 12).

## 9. SHA1 lookup from Sysmon and Amcache

`NemesIIS_Hunter.ps1:1063`-`:1080` and `:1720`-`:1750`.

- `Add-ByPath` (`:1065`) stores each SHA1 by its path **without the drive letter**, lower case
  (`Get-PathKey`, `:1064`). The drive letter changes between a live system and a mounted image.
- `Get-FileSha1` (`:1068`) is asked for a file, the time it was written (`From`), the time it
  was rewritten or deleted (`To`), its size, and whether it was rewritten. It looks at
  **Sysmon first**, then **Amcache**.
  - The hash must have been seen between `From` and `To` (+/- 2 seconds), so it belongs to
    **this version** of the file.
  - An Amcache hash is used but marked with a doubt when the size differs (another version),
    when the file was written more than once, or when the file is larger than 30 MB (Amcache
    hashes only the first 30 MB).
  - Result: `Sysmon event N at <time>`, `Amcache, entry of <time>[: doubt]`, `Sysmon logged no
    SHA1, only <other hash>`, or `Not recorded`. This is the `FileSHA1Source` column.
- Stage 5e1 (`:1720`): if given, `AmcacheParser` is run on `Amcache.hve` (`:1725`-`:1741`) into
  `<output>\AmcacheParser`. If the hive was copied while in use and its `.LOG1`/`.LOG2`
  are missing, it retries with `--nl` and warns. CSV files with `SHA1` and `FullPath`
  columns are read (`:1744`-`:1738`).

## 10. File history from `$MFT` and `$J` (MFTECmd)

`NemesIIS_Hunter.ps1:1757`-`:2065`.

- `$csvCode` (`:1758`) is a small C# class that reads MFTECmd's CSV row by row and keeps only
  rows that matter, because an `$MFT` can have a million rows.
- If you gave a folder with `$MFT` and `$Extend\$J`, MFTECmd is run on them (`:1828`-`:1846`) into
  `<output>\MFTECmd`. If a damaged `$MFT` stops it before `$J`, `$J` alone still has names and
  times but **no folders** (`:1836`).
- If you gave MFTECmd's CSV files instead, they are read directly (`:1817`).
- The tool follows files named in the logs through `$J` (`:1853`). Warnings: unknown time format
  (`:1902`), empty `$J` (`:1910`), `$J` starts after the first attack request because Windows
  overwrites old records (`:1912`), no `$MFT` so it is unknown if a file is still on disk
  (`:1921`).
- **One life per file** (`:1925`): an `$MFT` entry number plus its sequence number identify a file
  whatever its names. Events CREATED, RENAMED, DELETED, and so on, are added to its life.
  `State` is `On disk`, `Deleted` or `Unknown, no $MFT` (`:1950`). Without folders, files are
  matched by name only, and the tool warns that different files with the same name can mix
  (`:1928`).
- The `$MFT` time used as "created" is the `0x30` (file name) time when present, as it is
  harder to fake than `0x10` (`:1959`).
- Rows are shown in `File_History.csv` and in the timeline as `FILE CREATED`, `FILE RENAMED`, ...

## 11. Steps and the one timeline

- **Steps (5c, `:1706`)**: a web request, the command it ran, and the request that read the
  command's output belong to the same **step** (`w1`, `w2`, ...). The tool looks for a `FILE READ`
  request whose file name was written by a command line of the web server (`:1709`-`:1711`). If no
  event shows who wrote the file, it uses the last unread command from the same IP in the
  60 seconds before, unless another is just as likely (`:1716`-`:1718`).
- **Timeline (5d, `:2072`)**: web rows, host rows and file rows are joined in `$combined` (`:2138`).
  IIS times have whole seconds only, so within one second a request goes before its command
  and a read after it (`:2082`).

## 12. The MITRE ATT&CK mapping

`NemesIIS_Hunter.ps1:2156`-`:2475`. Names and IDs are from ATT&CK **v20.1** (`:2158`).

### The tables

- `$attackNames` (`:2159`): `ID = 'Technique name|Tactic'`. About 70 techniques, for example
  T1190 *Exploit Public-Facing Application*, T1505.003 *Web Shell*, T1134.001 *Token
  Impersonation/Theft*, T1027 *Obfuscated Files or Information*, T1071.001 *Web Protocols*.
- `$attackReplaced` (`:2182`): IDs that ATT&CK replaced (for example T1562 became T1685),
  because Hayabusa rules can still carry the old ones.
- `$needsAdmin` (`:2183`): techniques that need admin rights. Used to judge a `Failed` result.
- `$scriptPage` (`:2184`): file types that count as a web page (`.aspx`, `.ashx`, `.php`, ...).

### Looking at commands

```mermaid
flowchart LR
    C[command line] --> P[Get-CommandParts]
    P -->|every program,<br/>also inside cmd /c, powershell -c, -enc| R[Get-PartTechniques]
    R --> L[level Confirmed or Likely + why]
```

- `Get-CommandParts` (`:2187`) splits a command line at `&`, `|`, `;` and newlines, up to
  6 levels deep (`:2188`), and looks **inside** `cmd /c`, `powershell -Command`, a decoded
  `-EncodedCommand` and tools that run a command for you (potato tools, `psexec`, ...).
- `Get-PartTechniques` (`:2221`) looks at the **program and its arguments**, not at words
  anywhere in the text (comment at `:2157`). For example `whoami` gives T1033, `net
  localgroup` gives T1069.001, a download via `certutil` gives T1105, and a Windows program
  name outside the Windows folders gives T1036.005 through `Test-FakeName`.

A download is read from its command. `Invoke-WebRequest`, `irm` and similar with an output
file (`-OutFile`) is `Confirmed` T1105, "Downloads a file". Code downloaded and run in memory
(`iex (irm ...)`, `Invoke-Expression (Invoke-WebRequest ...)`) is `Confirmed` T1105, "Downloads
code and runs it in memory". Any other web request is `Likely` T1105, "Gets something from the web".

### Rules for the web requests and files

In `$evidence` building (`:2327`-`:2428`):

| Technique | Level | When |
|---|---|---|
| T1190 | Confirmed | The server compiled a page with the injected code of this request (`:2340`) |
| T1027 | Confirmed | The URI had `double-enc` or `overlong-uni`: encoding used to bypass filters (`:2344`) |
| T1071.001 | Likely | The request had `suspect-ua`: a scanner user agent (`:2345`) |
| T1505.003 | Confirmed | Injected code writes a script page (`:2346`) |
| T1134.001 | Confirmed | A web-server child runs as SYSTEM after a command named like a potato tool (`:2355`) |
| T1036.005 | Confirmed/Likely | A file with a Windows name outside the Windows folders (`:2411`) |

The event rules for Defender, ASP.NET errors and PowerShell 400 are listed in section 8.

### The levels

- **Confirmed**: the command, event or file itself shows it.
- **Likely**: it needs interpretation.
- **Not tied to the attacker**: only the time fits (`Weak`, `:2446`).
- **Hayabusa hint**: only a rule's tag says it (`:2451`). Kept separate and not counted.
- **Not mapped**: events no rule covered (`$unmappedRows`, `:2471`).

`$resultOrder` (`:2434`) ranks the result of each use: `Worked`, `Ran, result not logged`,
`No new file seen`, `Probably failed`, `Failed`. `MITRE_Techniques.csv` has one row per
IP, level and technique with the first and last time, the result, and the proof record
(`IIS log line N`, `file record N`, ...).

## 13. The attackers table (stage 5e)

`NemesIIS_Hunter.ps1:2481`-`:2540`.

- `Add-Trait` (`:2484`) collects traits that several IPs share: the same user agent, the same
  commands, the same file names. They are **shown**, and **the IPs are never merged**
  (comment at `:2482`).
- `$hideNames` (`:2490`) replaces the request ID and names in a text with `*`, so two IPs
  that did the same thing with different IDs still look alike.
- After the event logs are read, an IP whose web-server child processes ran commands gets `Rank` 5 (`Commands ran`) or 6 (`Commands ran as SYSTEM`) (`:2526`-`:2520`).
- `$attackerRows` (`:2534`) is sorted by `Rank` (best first), then first time, then IP.

## 14. Saving the output (stage 6)

`NemesIIS_Hunter.ps1:2546`-`:2640`.

- `Save-Rows` (`:2548`) writes `<name>.csv` (UTF-8) or `<name>.json`. An empty result writes
  `No results`.
- Files: `Timeline`, `Attackers`, `MITRE_Techniques`, `By_IP\Timeline_<ip>`,
  `Unmatched_Requests`, `All_Compiled_Files`, and when the part ran `Host_Events`,
  `Hayabusa_Alerts`, `File_History` (`:2560`-`:2584`). Old `Host_Events`/`Hayabusa_Alerts`/
  `File_History` files of an earlier run are deleted first (`:2554`).
- `Summary.txt` (`:2586`-`:2612`) holds the counts, the notes and all warnings.
- `Summary.txt` also has a "Skipped by choice" line for each source skipped with a switch. Nothing
  found in a skipped source proves anything either way.
- Without `-Quiet`, the timeline, the high and medium events (first 200) and the summary
  are also printed (`:2609`-`:2626`).
- **Safe text** (`ConvertTo-SafeText`, `:195`): evidence text can be attacker-controlled. It
  removes control characters, and puts a `'` in front of text that starts with `=`, `+`, `@` or
  `-`, so a spreadsheet does not run it as a formula. It is used on every URI, user agent,
  payload and detail.

## 15. The installer

`Install_NemesIIS_Hunter.ps1`:

1. The script is stored as gzip then Base64 in a here-string (`$PayloadB64`, starts at `:24`).
2. `$ExpectedSHA256` (`:1180`) is the fingerprint of the script.
3. It decodes the Base64 (`:1191`), unzips it in memory (`:1194`-`:1198`), computes SHA-256
   (`:1202`-`:1205`) and compares (`:1207`).
4. Only if equal it writes `NemesIIS_Hunter.ps1` to `-Destination` (default: the installer's
   folder). Otherwise it throws `Installer payload is corrupt or tampered.` (`:1211`).

**When you change the script you must rebuild the installer** (new payload and new
`$ExpectedSHA256`), or it will refuse to install.

## 16. The banner

`Show-NemesIISBanner`: `NemesIIS_Hunter.ps1:325`-`:347`. Called at `:418`.

- It prints a box and the name in big letters with ANSI colors: `$c` cyan (`ESC[96m`),
  `$y` yellow (`ESC[93m`), `$r` reset (`:327`-`:330`).
- Each row between the two vertical box-border characters must be **66 characters** wide, or the right edge breaks.
- With `-Quiet`, no banner: a one-line header is shown instead (`:418`).
- **File encoding**: the box and letters are not ASCII. Windows PowerShell 5.1 reads a file
  without a BOM as the system code page, which turns them to junk. So
  `NemesIIS_Hunter.ps1` must stay **UTF-8 with BOM** (first bytes `EF BB BF`). The comment at
  `:168` in older copies says "pure ASCII"; that is out of date.
- The picture at the top of the README, `docs/banner.svg`, is made from these same rows.
  After you change the banner, run `powershell -ExecutionPolicy Bypass -File .\tools\New-BannerSvg.ps1`
  to make it again (it stops with an error unless it finds exactly 6 rows).
- `.gitattributes` has `*.ps1 -text`, so Git keeps the file byte for byte (line endings too)
  and the SHA-256 stays the same everywhere.

## 17. The tests

`tests/Test-NemesIIS_Hunter.ps1` builds made-up evidence in the temporary folder (IIS logs,
`.compiled` files, and optionally an `.evtx`, Hayabusa and MFTECmd results), runs the script
on it, and prints `PASS` or `FAIL` for each check. The attack commands are only text; nothing
is started. No test checks the banner art.

```powershell
.\tests\Test-NemesIIS_Hunter.ps1
```