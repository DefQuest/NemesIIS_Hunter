# Scenarios

A scenario is one PowerShell data file (`.psd1`) that describes a whole made-up
incident. The same file drives the full-chain test
(`tests/Test-NemesIIS_Hunter.ps1`), the artifact builder
(`tests/Build-LabArtifacts.ps1`) and, in the VM lab, the steps that people run
by hand. Nothing in it is real: every name, address and command is invented,
and all IP addresses are documentation addresses (203.0.113.0/24,
198.51.100.0/24, 192.0.2.0/24).

Attack commands are only text. No script ever starts anything from a
scenario. PowerShell commands stay plain here; `Build-LabArtifacts.ps1` turns
each PowerShell part into `powershell -NoProfile -enc <base64>` at build time
with its `ConvertTo-EncodedCommand` helper (the plain text stays in the
scenario; no encoded blob is stored). The tool shows the decoded text in the
Timeline Details and keeps the raw encoded command line in `Host_Events.csv`.

## Keys

| Key | What it holds |
|---|---|
| `Name` | One line that describes the case. |
| `Hosts` | Name and IP address of each made-up computer. |
| `Attackers` | Short letter (`A`, `B`, `C`) and IP address of each attacker. |
| `Others` | The scanner IP, the tool and exfiltration host, and the benign clients. |
| `Tail` | The page path that follows the attack id in a request (`$tail` in `tests/Lib/NemesIIS-Helpers.ps1`). |
| `Benign` | Normal traffic: time range, step in seconds, user agent, and the requests that repeat. |
| `OtherAttacks` | Attacks by a scanner or an automated tool, with no injected page. |
| `Refused` | One request that HTTP.sys refused; it belongs in `httperr`, never in the IIS log. |
| `Compiled` | One injected `.compiled` page per row: ID, time, attacker, code (`C` command, `R` read a file, `M` marker), and the command or the output file. An optional `Payload` is appended to the compiled page next to the fixed code; row `aaaa0015` uses it to carry the base64 of a memory-only mock. A matching request (same ID, status 200) is written at the row time. |
| `RequestsNoFile` | Attack requests with a page ID but no `.compiled` file. |
| `Events` | Extra host events: `Process`, `Network`, `FileCreate`, `Logon`, `Service`, `LogClear`, and later more kinds. The builder adds the Sysmon 1 and 4688 events of every `Compiled` row itself. |
| `Files` | `$J`/`$MFT` entries: path, time, and `New` or `Delete`. A path without a date is on the lab day. |
| `OldLogs` | A week of older IIS logs: `Days`, `From`, lines per day, the most probe lines per day, and `RotatedDay` (one file whose header changes in the middle). An existing log is never overwritten. |
| `Amcache` | Amcache rows: path, SHA1, entry time. |
| `Alerts` | Hayabusa results: level, rule title, computer, channel, event ID, and the text that names the event. |
| `Truth` | What the tool must report, per attacker: result and request count. |

Times are `HH:mm:ss` (or `HH:mm:ss.fff`) on 2026-11-20 UTC unless they carry a
date. The builder can move the whole day with `-BaseDate`.

## The chain in order

1. Normal browsing from two clients, 09:30 to 09:59.
2. A scanner tries SQL injection, Log4Shell and sqlmap, 09:45 to 09:47.
3. Attacker A injects a page and runs commands from 10:00:00: whoami, read
   the output, download a tool, run discovery, move to FILE01 with `net use`
   and a service, copy finance shares, archive them, send the archive out,
   fetch a file with `certutil`, then load a base64-encoded, in-memory C# marker
   inside `w3wp` at 10:02:35 (no file on disk), and finally delete files and
   clear the System log. In the VM lab the same step is `Lab.aspx?step=19`; the
   marker is fetched from the suspended VM's `.vmem` image.
4. Attacker C sends three attack requests with no page file, and one request
   that HTTP.sys refuses, 10:00:50 to 10:00:53.
5. Attacker B injects a page at 10:10:00, runs commands, creates and runs a
   scheduled task, and reads its output at 10:10:40.

The expected end state is in `Truth`: A's commands ran as SYSTEM, B's ran as
the application pool, and C only tried.
