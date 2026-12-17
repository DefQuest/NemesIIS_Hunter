# NemesIIS Hunter

> **⚠️ TESTING STATUS — USE WITH CARE**
>
> This tool is under active development and has **not yet been validated against a wide range of real-world cases**.
> Output may contain **false positives**: legitimate admin activity (encoded PowerShell commands, security scanners, tools touching WinSxS paths) can trigger detection rules designed for attacker behaviour.
> **Always verify every finding manually against the raw evidence before drawing conclusions or reporting.**
>
> Known false-positive scenarios:
> - Encoded PowerShell used by legitimate admin scripts (matches obfuscation detection)
> - Security scanners with unusual `User-Agent` strings (matches suspect-UA rules)
> - Applications that legitimately access ASP.NET WinSxS paths
> - MITRE technique attribution based solely on a time-window match (tagged as *"Not tied to the attacker"*)
>
> If you encounter incorrect detections, please open an issue — test cases help improve accuracy.

Finds out what an attacker did on an IIS server through **NemesIIS (CVE-2026-142748)**, and writes it as one timeline.

It starts from the `.compiled` files that ASP.NET leaves behind, finds the web request behind each one, and follows what that request did on the server. It is one PowerShell script, it only reads the evidence, and it needs no installation.

![How it works: each kind of evidence answers one question, and the answers become one timeline](docs/how-it-works.svg)

## Quick start

1. Collect the files from the server, for example with KAPE, keeping the Windows folder layout (`C\Windows\...`, `C\inetpub\...`).
2. Download `NemesIIS_Hunter.ps1` and run it in Windows PowerShell 5.1 on your analysis computer:

```powershell
powershell -ExecutionPolicy Bypass -File .\NemesIIS_Hunter.ps1 -Path "D:\case\Artifacts"
```

The results go to a new folder on the Desktop. Start with `Summary.txt`, then open `Timeline.csv`.

`-Path C:\` checks the computer it runs on. Use an administrator PowerShell for that, or the event logs cannot be read.

## What you get

![Part of the timeline of a made-up case, with MITRE techniques and their state](docs/timeline.svg)

| File | What is in it |
|---|---|
| `Summary.txt` | The short version, with warnings about missing or damaged evidence |
| `Timeline.csv` | Web requests, commands, files and alerts in order |
| `Attackers.csv` | One row per IP address: how far it got, and which other IPs behave alike |
| `MITRE_Techniques.csv` | Every ATT&CK technique, how sure it is, and the log record that proves it |
| `File_History.csv` | Files from creation to deletion, also if renamed (needs `$MFT` and `$J`) |
| `Host_Events.csv` | Everything found in the event logs, also what is not in the timeline |

If more than one IP is in the timeline, each also gets its own in the `By_IP` folder. A complete example is in [`sample`](sample).

### The same case as a graph

![Graph of the made-up case: one IP address, six requests, and one command that ends as SYSTEM](docs/attack-graph.svg)

This picture was made from the sample timeline to explain it. The tool does not draw graphs.

## How sure is each result?

The tool says how it knows something, so you can check it.

| Column | Values |
|---|---|
| `Match` (request and `.compiled` file) | **Exact**: the same request ID is in both. **Probable**: no ID, but only one fits the time. **Ambiguous**: several fit. **None** |
| `IPBasis` (event and IP address) | From strong to weak: the request itself, reading the command's output, the only IP that fits the time, the IP named in the event. **Time window only** is weak |
| `MITRE` | **Confirmed**: the command, event or file shows it. **Likely**: needs interpretation. **Not tied to the attacker**: only the time fits. **Hayabusa hint**: only a rule's tag says so. A failure is added, as in `[Confirmed, probably failed]` |
| `FileSHA1Source` | Sysmon or Amcache. *Not recorded* means no log has the hash |

Nothing is left out because of its name alone, as attackers copy the names of Windows programs. Path, parent process and command line must fit too.

## Evidence it uses

| Evidence | Needed? | Where it is looked for under `-Path` |
|---|---|---|
| `.compiled` files | Yes | `Windows\Microsoft.NET\...\Temporary ASP.NET Files` |
| IIS logs | For IP addresses | `inetpub\logs\LogFiles`, or the folder named in the IIS settings |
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

`.\NemesIIS_Hunter.ps1 -Help` lists all of them, and `Get-Help .\NemesIIS_Hunter.ps1 -Full` explains every column.

## Limits

- **It is new.** It has been tested on made-up evidence and one training case, not on many real incidents. Check important findings against the original logs.
- **It needs the `.compiled` files.** If that folder is gone, the tool stops. If only some files were deleted, their requests are listed in `Unmatched_Requests.csv`.
- **No finding does not mean a clean server.** Logs can be missing, overwritten or deleted.
- **One IP address is not one person.** An attacker can use several, and several people can share one.
- **It does not cover CVE-2026-105519**, the separate IIS flaw patched on 10 December 2026.
- **It does not patch or clean anything.**

## About the vulnerability

NemesIIS is a remote code execution flaw in the runtime compilation of ASP.NET on .NET Framework. Microsoft patched it on 8 December 2026 and says it is being exploited. Patching needs a full reboot, and does not remove an attacker who is already inside or who has stolen the machine keys. See [Microsoft's guidance](https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/).

This repository has no exploit. The tests contain made-up attack commands as text, so antivirus may complain about them. You do not need the `tests` folder to use the tool.

## Tests

```powershell
.\tests\Test-NemesIIS_Hunter.ps1
```

They build made-up evidence in the temporary folder, run the script on it and check the results. More checks run if you also give an `.evtx` file, the Hayabusa folder, and the folder with MFTECmd and AmcacheParser, in that order.

## Reporting a problem

Open an issue with the version and the message you got. **Never attach real evidence**: it can contain passwords, personal data and customer names.

## Licence

[MIT](LICENSE). MITRE ATT&CK is a registered trademark of The MITRE Corporation. This project is not connected to Microsoft or MITRE.
