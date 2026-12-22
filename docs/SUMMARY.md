# NemesIIS Hunter in one page

> Results can contain false positives. Always check every finding against the raw
> evidence before you report it. See [USAGE.md](USAGE.md#known-false-positives).

## What it is

NemesIIS Hunter is one PowerShell script (`NemesIIS_Hunter.ps1`, Windows PowerShell 5.1).
It reads evidence copied from an IIS web server that was attacked through
**NemesIIS (CVE-2026-142748)**, and shows what the attacker did, in order, as one timeline.

It only **reads** the evidence. It does not change it, does not need internet, does not
ask questions, and contains no exploit.

## Who it is for

- Incident responders and forensic analysts who got a disk copy, or a set of collected
  files, from an IIS server.
- Anyone asked "was this server hit, and what happened after?"

You do not need to write code. You need to know how to open PowerShell and where your
evidence folder is.

## What goes in

| Evidence | Needed? | What it tells the tool |
|---|---|---|
| `.compiled` files (`Temporary ASP.NET Files`) | **No**, if the IIS logs hold the attack | Which pages were compiled with injected code, and what that code does |
| IIS logs (`.log`) | For IP addresses | Which web request caused each file, and who sent it |
| Event logs (`.evtx`), best with Sysmon | Optional | What ran on the server after the request |
| `$MFT` and `$J` | Optional | Files created, renamed, deleted |
| `Amcache.hve` | Optional | SHA1 of programs, when Sysmon has none |
| Helper tools: Hayabusa, MFTECmd, AmcacheParser | Optional | Sigma alerts, and reading `$MFT`/`$J`/Amcache. Not included |

You point the tool at one folder with `-Path`. It finds the rest by itself.

## What comes out

Everything goes to a new folder on the Desktop (or `-OutputDir`).

| File | What is in it |
|---|---|
| `Summary.txt` | The short version, with warnings about missing or damaged evidence. Read this first |
| `Timeline.csv` | Web requests, commands, files and alerts, in order |
| `Attack_Timeline.html` | Interactive graph of the attack, with filters, an inspector, an unmatched-requests tab and a print view. Opens offline in a browser |
| `Attackers.csv` | One row per attacker IP: how far it got |
| `MITRE_Techniques.csv` | ATT&CK techniques, how sure each is, and the proof |
| `File_History.csv` | Files from creation to deletion (needs `$MFT` and `$J`) |
| `Host_Events.csv` | Everything found in the event logs |
| `Lateral_Movement.csv` | Remote logon, service install and remote process events on another host, tied to the attack |
| `Unmatched_Requests.csv`, `All_Compiled_Files.csv` | Suspicious requests with no file, and every `.compiled` file seen |
| `Hayabusa_Alerts.csv` | Hayabusa alerts, if Hayabusa was used |
| `By_IP\` | One timeline per IP, when there is more than one IP |
| `Run_Log.txt` | Progress messages, written only with `-Quiet` |

`-Format JSON` writes JSON instead of CSV.

## How it works, in four lines

1. Find the `.compiled` files with injected code.
2. Find the web request behind each one in the IIS logs. That gives the attacker IP.
3. Follow what that IP did: event logs, Hayabusa, `$MFT`/`$J`, SHA1 lookups.
4. Tag MITRE ATT&CK techniques and write one timeline.

![How it works](how-it-works.svg)

## What it does not do

- It does not collect evidence. You collect it first.
- It does not prove anything alone. Each result says **how sure** it is
  (`Exact`, `Probable`, `Confirmed`, `Likely`, ...). Check the raw record.
- It does not send anything over the network. The graph is one HTML file with everything inside it.

## Next

- [USAGE.md](USAGE.md): install, run, read the results.
- [EXPLANATION.md](EXPLANATION.md): how the code works, part by part.
