# How to use NemesIIS Hunter

A step-by-step guide for people who have never used it.

> Still under test. Results can contain false positives. Check every finding against the
> raw evidence.

## Before you start

You need:

- A Windows computer with **Windows PowerShell 5.1** (the one that comes with Windows).
- Your evidence copied to a folder, for example `D:\case\Artifacts`.
  The tool needs at least the `.compiled` files, or the attack requests in the IIS logs. It works best with IIS logs and event logs too.
- Optional: Hayabusa, MFTECmd and AmcacheParser. They are separate projects and are not
  included. **Never download tools you did not plan to use.** The tool does not download anything.

To scan the live computer instead (`-Path C:\`), open PowerShell **as administrator**,
or the event logs cannot be read.

## Step 1: Get the script (offline installer)

The installer `Install_NemesIIS_Hunter.ps1` has the whole script packed inside it
(compressed with gzip, then written as Base64 text). It needs **no internet**.
This is handy when you must move the tool to a clean analysis machine on a USB drive.

1. Copy `Install_NemesIIS_Hunter.ps1` to the analysis machine.
2. Open PowerShell in that folder and run:

```powershell
powershell -ExecutionPolicy Bypass -File .\Install_NemesIIS_Hunter.ps1
```

To put the script in another folder:

```powershell
powershell -ExecutionPolicy Bypass -File .\Install_NemesIIS_Hunter.ps1 -Destination "D:\tools\NemesIIS"
```

### The SHA-256 check

A SHA-256 hash is a fingerprint of a file. If one byte changes, the fingerprint changes.
The installer knows the correct fingerprint of the script. It unpacks the script in memory,
computes the fingerprint, and compares:

- `[+] Hash OK: ...` : the script is exactly the one that was packed. It is then written to disk.
- `[!] Hash mismatch!` : the installer is damaged or was changed. **Do not use the output.**
  Get a fresh copy of the installer from the repository.

In a mismatch, nothing is written (the installer stops with an error).

You can check the written script yourself:

```powershell
Get-FileHash .\NemesIIS_Hunter.ps1 -Algorithm SHA256
```

The value must be the same as `Hash OK` printed by the installer. (Do not edit the script
file and then compare: any edit, even a space, changes the hash.)

If you do not need the installer, you can copy `NemesIIS_Hunter.ps1` itself.
Keep it **UTF-8 with BOM** (see [EXPLANATION.md](EXPLANATION.md#16-the-banner)).

## Step 2: Put the evidence in place

You usually do nothing here. Give the folder that holds `C\Windows` and `C\inetpub` and
the tool looks for these places inside it:

| Evidence | Where it is looked for under `-Path` |
|---|---|
| `.compiled` files | `Windows\Microsoft.NET\...\Temporary ASP.NET Files` |
| IIS logs | `inetpub\logs\LogFiles`, or the folder named in the IIS settings (`applicationHost.config`) |
| HTTP.sys error log | `Windows\System32\LogFiles\HTTPERR\httperr*.log`. Requests HTTP.sys refused before ASP.NET ran. They are listed as unmatched, never as a page |
| Event logs | `Windows\System32\winevt\Logs` |
| `$MFT` and `$J` | Root of the drive and `$Extend` |
| `Amcache.hve` | `Windows\AppCompat\Programs` |

If you have **more than one** collection under the same folder, the tool stops and lists them.
Choose one with `-Path`, or give `-CompiledPath`.

## Step 3: Run it

The basic command:

```powershell
powershell -ExecutionPolicy Bypass -File .\NemesIIS_Hunter.ps1 -Path "D:\case\Artifacts"
```

The first thing you see is the banner, then `[*] Looking for collected files in ...`.
It can take a few minutes with big logs, `$MFT` and Hayabusa.

With no arguments the tool prints help and searches nothing. `-Help` also prints help.

### Useful options

| Option | What it does |
|---|---|
| `-OutputDir <folder>` | Where to save the results. Default: a new folder on the Desktop |
| `-Quiet` | Shows only the summary at the end. Progress goes to `Run_Log.txt` |
| `-EventScan Lightweight` | Reads only the main event logs. Faster. (`Aggressive` is the default, `None` skips event logs) |
| `-Format JSON` | JSON instead of CSV |
| `-NoHtmlGraph` | Do not write `Attack_Timeline.html` |
| `-ToolsPath <folder>` | Folder with Hayabusa, `MFTECmd.exe`, `AmcacheParser.exe` |

Only if something is not found or is somewhere else:

| Option | What it does |
|---|---|
| `-CompiledPath`, `-IisLogPath`, `-EventLogPath` | Point to that evidence directly |
| `-HayabusaPath <path>` | Hayabusa program, its folder, or its CSV/JSON results. `none` = skip |
| `-FileSystemPath <folder>` | Folder with `$MFT` and `$Extend\$J`, or the CSV files MFTECmd made. `none` = skip |
| `-HttpErrPath <folder>` | The HTTP.sys error logs (refused requests). `none` = skip |
| `-AmcachePath <path>` | `Amcache.hve`, its folder, or AmcacheParser CSV files. `none` = skip |
| `-FileTimeOffsetHours <n>`, `-MaxGapSeconds <n>` | Time matching. Rarely needed |

### Skip a source

These skip one source for this run only. Do not give a skip switch together with a path or setting for the same source: the tool stops and says so. `none` in a path option also skips.

| Option | What it does |
|---|---|
| `-NoIisLogs` | Do not read the IIS logs. Then there are no IP addresses |
| `-NoHttpErr` | Do not read the HTTP.sys error logs |
| `-NoEventLogs` | Do not read the event logs or run Hayabusa. Same as `-EventScan None` |
| `-NoSysmon` | Read the event logs, but not the Sysmon log |
| `-NoHayabusa` | Do not run or read Hayabusa |
| `-NoMft` | No file history from `$MFT` and `$J` |
| `-NoAmcache` | No SHA1 hashes from Amcache |

`Summary.txt` lists what was skipped under "Skipped by choice". Nothing found in a skipped source proves anything either way.

Example: `.\NemesIIS_Hunter.ps1 -Path "D:\case\Artifacts" -NoMft -NoAmcache`

Example with everything:

```powershell
powershell -ExecutionPolicy Bypass -File .\NemesIIS_Hunter.ps1 -Path "D:\case\Artifacts" -ToolsPath "D:\tools" -OutputDir "D:\case\results"
```

The tool never starts a program found among the evidence. Helper tools are only taken from
next to the script, the Desktop, `PATH` or `-ToolsPath`.

## Step 4: Read the output

Open the results folder. Read the files in this order.

1. **`Summary.txt`**: counts, the attacker IPs, and **warnings**. Read the warnings first.
   A missing log or a damaged event log is written here. "None" in a result does not
   mean "clean" if a warning says evidence is missing.
2. **`Timeline.csv`**: one row per event, in time order (UTC). Follow the `Step` column:
   a web request, the command it ran, and the request that read the output.
3. **`Attack_Timeline.html`**: the same timeline as a graph in your browser. Open it by
   double-click; it works offline. See [Reading the attack graph](#reading-the-attack-graph)
   below.
4. **`Attackers.csv`**: one row per IP. The `Result` says how far it got:
   `Tried only`, `May have worked`, `Code may have run (other IPs fit too)`, `Code ran`, and with event logs `Commands ran` or `Commands ran as SYSTEM`.
5. **`MITRE_Techniques.csv`**: ATT&CK techniques with the proof record.
6. `File_History.csv`, `Lateral_Movement.csv`, `Host_Events.csv`, `Unmatched_Requests.csv`: details.

The `sample` folder has a full example. Open it side by side.

### How sure is each result?

| Column | Meaning |
|---|---|
| `Match` (request and `.compiled` file) | **Exact**: the same request ID is in both. **Probable**: no ID, but only one request fits the time. **Ambiguous**: several fit. **None**. **Repeat**: the same request sent again |
| `IPBasis` (event and IP) | From strong to weak: the request itself, the command's output being read, the only IP that fits the time, the IP named in the event. **Time window only** is weak |
| `MITRE` level | **Confirmed**: the command, event or file shows it. **Likely**: needs interpretation. **Not tied to the attacker**: only the time fits. **Hayabusa hint**: only a rule's tag says so |
| `FileSHA1Source` | Sysmon, or Amcache. *Not recorded* means no log has the hash |

Rule of thumb: trust `Exact` and `Confirmed`. Check `Probable`, `Likely` and
`Time window only` by hand.

## Reading the attack graph

`Attack_Timeline.html` is one file. Copy it anywhere; it loads nothing from the internet.
If you do not want it, add `-NoHtmlGraph` to the run. An old graph in the output folder is
then removed so it cannot sit next to fresh results.

The page opens in **Analyst view**. The header has a Manager / Analyst switch, a
Light / Dark theme switch, **Print / PDF** and a **Filters** button for small screens.

**Lanes.** Each row is one kind of object, top to bottom in the order of the attack:
attacker IP, web request, injected page (`.compiled`), command or program, file change,
and detection alert. Shape and label also tell the lanes apart, so color is never the
only clue. An empty lane stays visible with `(none)`, so you know that source was
checked. The lane label says the count.

**Links.** Every arrow is a link the tool already made; the page never guesses by time.
Line style shows how sure the link is: solid = exact, dashed = probable, dotted = weak
(time window or several IPs). If you hide middle nodes, a `⋯` bridge shows the chain and
its weakest link; click or hover it to see the path. Time advances left to right, with
gaps between steps compressed.

**Filters.** On the left: layers with counts, file changes by Created / Changed / Renamed /
Deleted, ATT&CK tactics and techniques, confidence, and attacker IPs (with a status chip
and an **Only this IP** button). Every filter shows `shown/total`. Three presets sit above
the graph:

| Preset | What it shows |
|---|---|
| Show all | Everything |
| Core attack chain | The attacker, web requests, pages that led to something, commands, created and renamed files, alerts. Hides changed/deleted files and weak links |
| Web + file changes | Attacker, web requests, pages and all file changes. Hides commands and alerts |

A preset only changes the checkboxes; you can adjust them afterwards. **Reset filters**
puts them back.

**Inspector.** Click a node (or a row in the Evidence table tab) to open the drawer on the
right. It shows what happened, who, how sure the link is, the parent and children, file
or program details, web request columns, and the raw evidence record. `Copy` buttons copy
long values. `Esc` closes the drawer.

**Manager view.** Shows only the executive summary, the plain-language story, and the
core attack chain. Node labels are larger, technique chips are hidden, and the inspector
keeps only the first three sections. The page remembers your view and theme in the browser.

**Print / PDF.** Click **Print / PDF** (or use the browser's print). The printout uses
A4 landscape, light colors, and keeps the navy header. It has, in order: the summary
cards and full story; the graph under the current filters with the legend and a footer
line (tool version, time, filters and item count); and the Evidence table of the visible
nodes. Line styles and the `⋯` bridge marker still read in black and white.

The bottom tab **Evidence** lists every visible node in timeline order as a table. It is
the keyboard-friendly view: click a row to jump back to that node in the graph.

The bottom tab **Unmatched** lists every suspicious request that never became a step in the
graph — HTTP.sys refusals, repeats, and requests with no `.compiled` file. A summary strip
counts each reason and each IP, and the table sorts by any column (click a header). These
are the same rows as `Unmatched_Requests.csv`, so the timeline stays clean.

If an attack has very many file changes, the graph may show fewer items than
`Timeline.csv` to stay fast (up to 3000, dropping changed and deleted files first). The
page shows a yellow notice and `Summary.txt` has a warning; all items remain in the CSV.

## Known false positives

The tool flags requests and events that **look** like the attack. These can be harmless:

| What you see | Why it happens | How to check |
|---|---|---|
| A request with `suspect-ua` | The User-Agent matches a scanner or automation word list: sqlmap, nikto, nmap, nuclei, gobuster, `curl/0-7`, `python-requests`, `go-http-client`, `wget/`, ... Your own monitoring or admin scripts can look the same | Look at the IP and URI. Is it a known internal host? |
| A request with `weird-verb` | Any HTTP method outside GET, POST, HEAD, OPTIONS, PUT, DELETE, PATCH, TRACE, CONNECT scores. Some WebDAV or custom clients use others | Look at the verb and the application |
| `double-enc`, `overlong-uni`, `cmd-in-query`, `long-path` | Some applications really send `%25xx` in URLs, long URLs, or words like `curl=` or `cmd/` in the query | Open the raw log line. Real attacks of this kind also have `WinSxS`, dot-segments or VB code |
| `Tried only` attackers with 4xx/5xx answers | A scan that failed. The score still counts it | The `Status` column. 404 and 403 mean it did not work |
| `Probable` / `Ambiguous` matches | No request ID, so a request was chosen by time. Busy servers have many requests in the same seconds | Compare times. The tool warns when file times are rounded to 2 seconds |
| `Time window only` event or `Not tied to the attacker` technique | The event happened during an attack window but nothing links it to the attacker. Normal admin work in that window shows up | Look at the user, process and parent |
| `DOWNLOAD AND RUN` on a PowerShell line: `iex (irm ...)`, `Invoke-Expression (Invoke-WebRequest ...)` (T1105, `Confirmed`) | Some install and admin scripts do this on purpose | Look at the URL and who ran the command. `Confirmed` means the command line shows the download and run, not that it did harm |
| `POWERSHELL DOWNLOAD CRADLE` from Windows PowerShell event 400 (`HostApplication`) | The same download-and-run typed in a PowerShell window. Installers and admins do this too | Check the URL and the user. Its link to an attacker IP is only by time window unless the event names the IP |
| `Defender detected SuspVbBreakOut` (Defender 1116/1117, T1190) | Defender reports this VBScript pattern, which exploit code also uses. A file with that pattern can be harmless | Check the file name and path in the event |
| `ASP.NET ERROR ON ATTACK PAGE` (Application 1309/1310, T1190, `Likely`) | A page with a compile error in the ASP.NET system folders. A broken page can cause this too | Compare the time with the attacker's requests |
| `Hayabusa hint` | Only the tag of a Sigma rule says it. A tag describes the rule, not this case | Read the alert, ignore the tag if it does not fit |
| `Windows name outside Windows folders` (T1036.005, `Likely`) | A file named like `windowsupdate*.exe` outside the usual folders. Third-party software can do this | Check the path and the signature |
| Files or events from `.NET`, ASP.NET, PowerShell | Normal activity (compilers `csc.exe`, `vbc.exe`, DISM, PowerShell caches). The tool knows many of these and leaves them out, but an unusual server setup can still show some | Check parent process and command line |
| Test and sample data | The `tests` folder holds made-up attack commands as text. Antivirus can complain about them | Ignore. Not needed to run the tool |

## When something goes wrong

| Message | What it means |
|---|---|
| `No attack was found: there are no .compiled files and no attack request in the IIS logs.` | Wrong `-Path`, or the evidence has neither. Give `-IisLogPath` or the right `-Path`. Give the right folder |
| `Found more than one collection` | Choose one with `-Path` or `-CompiledPath` |
| `No IIS logs were found` / `Several IIS log folders` | Give `-IisLogPath`. Without IIS logs there are no IP addresses |
| `No Sysmon log found` | Fewer file and network events. Not an error |
| `-NoX and -Y cannot be used together. Leave one out.` | A skip switch was given with a path or setting for the same source. Remove one of them |
| `MFTECmd.exe was not found` | No file history. Put it next to the script or use `-ToolsPath`. Ask first before installing tools |
| `Amcache.hve was in use when it was copied` | Its log files are missing, so the newest entries may be missing |
| `Event logs skipped: no attack time was found` | No attack request was found, so there was no time to search around |
| `File times are N hour(s) from the IIS logs` | The tool corrected the time difference using exact matches |

## Reporting a problem

Open an issue on GitHub. Give the version (v4.2) and the message you got.
Do not attach real evidence.
