<p align="center">
  <img src="docs/banner.svg" alt="NemesIIS Hunter - CVE-2026-142748" width="720">
</p>

# NemesIIS Hunter

> **⚠️ Still Under TEST **
>
> Output may contain **false positives**
> **Always verify every finding manually against the raw evidence before drawing conclusions or reporting.**
>
> If you encounter incorrect detections, please open an issue test cases help improve accuracy.

Finds out what an attacker did on an IIS server through **NemesIIS (CVE-2026-142748)**, and writes it as one timeline.

It starts from the `.compiled` files that ASP.NET leaves behind (or, if they are gone, from the attack requests in the IIS logs), finds the web request behind each one, and follows what that request did on the server. It is one PowerShell script, it only reads the evidence, and it needs no installation.

## Featured in CyberDefenders

NemesIIS_Hunter is listed as a tool in the CyberDefenders lab [The Last One In - NemesIIS](https://cyberdefenders.org/blueteam-ctf-challenges/the-last-one-in-nemesiis/) and ships inside the lab VM under `Tools`.

| Lab page | Inside the lab VM |
|---|---|
| <img src="docs/cyberdefenders-lab.png" width="420" alt="CyberDefenders lab page for The Last One In - NemesIIS with NemesIIS_Hunter listed under Tools"> | <img src="docs/cyberdefenders-lab-vm.png" width="420" alt="Lab VM Tools folder containing NemesIIS_Hunter.ps1 next to the other forensic tools"> |

![How it works: each kind of evidence answers one question, and the answers become one timeline](docs/how-it-works.svg)

```powershell
powershell -ExecutionPolicy Bypass -File .\NemesIIS_Hunter.ps1 -Path "D:\case\Artifacts"
```

The results go to a new folder on the Desktop. Start with `Summary.txt`, then open `Timeline.csv`.

`-Path C:\` checks the computer it runs on. Use an administrator PowerShell for that, or the event logs cannot be read.

## Documentation

- [Summary](docs/SUMMARY.md) - the tool on one page
- [Usage](docs/USAGE.md) - install, run and read the results, step by step
- [How it works](docs/EXPLANATION.md) - the code, part by part

## What you get

![Part of the timeline of a made-up case, with MITRE techniques and their state](docs/timeline.svg)

| File | What is in it |
|---|---|
| `Summary.txt` | The short version, with warnings about missing or damaged evidence |
| `Timeline.csv` | Web requests, commands, files and alerts in order, with the request `Host` from `cs-host` |
| `Attack_Timeline.html` | Interactive graph of the attack, with filters, an inspector and a print view. Opens offline in any browser |
| `Attackers.csv` | One row per IP address: how far it got, and which other IPs behave alike |
| `MITRE_Techniques.csv` | Every ATT&CK technique, how sure it is, and the log record that proves it |
| `File_History.csv` | Files from creation to deletion, also if renamed (needs `$MFT` and `$J`) |
| `Host_Events.csv` | Everything found in the event logs, also what is not in the timeline |
| `Lateral_Movement.csv` | Remote logon, service install and remote process events on another host, linked back to the attack request (needs event logs from both hosts) |

If more than one IP is in the timeline, each also gets its own in the `By_IP` folder. A complete example is in [`sample`](sample).

### The same case as a graph

Open `Attack_Timeline.html` from the results folder in Edge, Chrome or Firefox. It needs no internet. The page draws the attack in lanes, from attacker IP through web request and injected page to commands, file changes and alerts. Click any node to see the link, the ATT&CK technique and the raw evidence. Switch to Manager view for the short story and the core chain, or print it as a PDF report. The **Unmatched requests** tab lists every suspicious request that never became an attack step — HTTP.sys refusals, repeats, and requests with no `.compiled` file — grouped by IP, so failed probes and scans stay visible without cluttering the timeline.

A live example built from the sample case is in [`sample/Attack_Timeline.html`](sample/Attack_Timeline.html): download it and open it in a browser. A larger one, with three attackers, lateral movement, BITS, a web shell and a week of older IIS logs, is in [`sample/full-chain`](sample/full-chain). A sanitized live VMware lab run with a real Godzilla `.NET` memory shell, Volatility 3 and FILE01 lateral movement is in [`sample/full-chain-vm2`](sample/full-chain-vm2).

![Attack graph page: summary cards, the graph of the made-up case and the filters](docs/attack-graph-html.png)

The same page's **Unmatched requests** tab: every refused, repeated or unmatched request, counted by reason and by IP, in a sortable table.

![Unmatched requests tab: reason and IP counts above a sortable table](docs/attack-unmatched-requests.png)

A short demo of the page, as a GIF: the graph, a selected node, the Manager view and the Unmatched requests tab.

![Animated demo of the attack graph page](docs/attack-graph-demo.gif)

## How sure is each result?

The tool says how it knows something, so you can check it.

| Column | Values |
|---|---|
| `Match` (request and `.compiled` file) | **Exact**: the same request ID is in both. **Probable**: no ID, but only one fits the time. **Ambiguous**: several fit. **No file**: the request looks like the attack, but no `.compiled` file was found for it. **None** |
| `IPBasis` (event and IP address) | From strong to weak: the request itself, reading the command's output, the only IP that fits the time, the IP named in the event. **Time window only** is weak |
| `MITRE` | **Confirmed**: the command, event or file shows it. **Likely**: needs interpretation. **Not tied to the attacker**: only the time fits. **Hayabusa hint**: only a rule's tag says so. A failure is added, as in `[Confirmed, probably failed]` |
| `FileSHA1Source` | Sysmon or Amcache. *Not recorded* means no log has the hash |

## Evidence it uses

| Evidence | Needed? | Where it is looked for under `-Path` |
|---|---|---|
| `.compiled` files | Yes | `Windows\Microsoft.NET\...\Temporary ASP.NET Files` |
| IIS logs | For IP addresses | `inetpub\logs\LogFiles`, or the folder named in the IIS settings |
| HTTP.sys error log (HTTPERR) | Requests refused before ASP.NET ran: more IPs, never a page | `Windows\System32\LogFiles\HTTPERR` |
| Event logs | For what ran on the server. Best with Sysmon | `Windows\System32\winevt\Logs` |
| `$MFT` and `$J` | Optional | Root of the drive and `$Extend` |
| `Amcache.hve` | Optional | `Windows\AppCompat\Programs` |

### Optional tools

These are separate projects with their own licences, and are not included here:

- [Hayabusa](https://github.com/Yamato-Security/hayabusa) adds Sigma alerts.
- [MFTECmd](https://github.com/EricZimmerman/MFTECmd) reads `$MFT` and `$J`.
- [AmcacheParser](https://github.com/EricZimmerman/AmcacheParser) reads `Amcache.hve`.

Put them next to the script or on the Desktop, or give their folder with `-ToolsPath`. You can also give their finished results with `-HayabusaPath`, `-FileSystemPath` and `-AmcachePath`.

## Options

| Option | What it does |
|---|---|
| `-Quiet` | Shows only the summary at the end |
| `-OutputDir <folder>` | Where to save the results |
| `-EventScan Lightweight` | Reads only the main event logs, which is faster |
| `-Format JSON` | JSON instead of CSV |
| `-NoHtmlGraph` | Do not write `Attack_Timeline.html` |
| `-NoIisLogs`, `-NoEventLogs`, `-NoSysmon`, `-NoHayabusa`, `-NoMft`, `-NoAmcache`, `-NoHttpErr` | Skip one source for this run. See the usage guide |

`.\NemesIIS_Hunter.ps1 -Help` lists all of them, and `Get-Help .\NemesIIS_Hunter.ps1 -Full` explains every column.

## About the vulnerability

NemesIIS is a remote code execution flaw in the runtime compilation of ASP.NET on .NET Framework. Microsoft patched it on 8 December 2026 and says it is being exploited. Patching needs a full reboot, and does not remove an attacker who is already inside or who has stolen the machine keys. See [Microsoft's guidance](https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/).

The parser and tests contain made-up attack commands as text, so antivirus may complain about them. The optional `tests/lab-vm` scripts are only for an isolated victim VM; do not run them on production. You do not need the `tests` folder to use the tool.

## Tests

```powershell
.\tests\Test-NemesIIS_Hunter.ps1
```

It builds made-up evidence in the temporary folder, run the script on it and check the results. More checks run if you also give an `.evtx` file, the Hayabusa folder, and the folder with MFTECmd and AmcacheParser, in that order.

## Reporting a problem

Open an issue with the version and the message you got.

## Licence

[MIT](LICENSE). MITRE ATT&CK is a registered trademark of The MITRE Corporation. This project is not connected to Microsoft or MITRE.
