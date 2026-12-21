# Full chain sample

Output of NemesIIS Hunter v4.2 on the made-up full-chain case in
`tests/Scenarios/FullChain.psd1`: three attackers, lateral movement to FILE01,
exfiltration, and a second attacker who hides behind a scheduled task. Every
name, account, command and time is invented, and all IP addresses are
[documentation addresses](https://www.rfc-editor.org/rfc/rfc5737). Folder paths
use the usual `C:\Users\Mohamed\AppData\Local\Temp\nh_lab` from the reproduce
commands below; nothing else was changed.

## Reproduce it

In Windows PowerShell 5.1, from the repository root:

```powershell
.\tests\Build-LabArtifacts.ps1 -Scenario .\tests\Scenarios\FullChain.psd1 -Out $env:TEMP\nh_lab -ToolsPath 'H:\winwows disk forewnsics tools\Eric suite net10'
.\NemesIIS_Hunter.ps1 -Path $env:TEMP\nh_lab -HayabusaPath $env:TEMP\nh_lab\Hayabusa.json -AmcachePath $env:TEMP\nh_lab\C\amc -ToolsPath 'H:\winwows disk forewnsics tools\Eric suite net10' -OutputDir .\sample\full-chain
```

Without the forensic tools, leave out `-ToolsPath`: the builder then writes the
`$MFT`/`$J` CSV files itself, and the tool reads them with `-FileSystemPath`.

## What to open first

1. `Summary.txt`: the three attackers and their results, then the MITRE list.
2. `Attack_Timeline.html`, in the Manager view: A's fifteen-step chain, B's four
   steps, and the requests that stayed unmatched. Step 6 and step 15 carry
   PowerShell as `powershell -NoProfile -enc <base64>`: `Timeline.csv` and the
   HTML show the decoded text in the Details column, while `Host_Events.csv`
   keeps the raw encoded command line. Step 15 is the base64-encoded, memory-only
   mock: its decoded command shows the inner base64 payload, and the compiled
   page carries the same base64 as a payload. No file was planted for it, so it
   has no `File_History.csv` row.

`Timeline.csv` is the same table as text, `Host_Events.csv` has every host
finding (also the ones not in the Timeline), `File_History.csv` follows
`upd.exe` from creation to deletion, and `By_IP\` has one timeline per
attacker.

## Known gaps

- A `.compiled` page seen only in `$MFT`/`$J` (deleted before it was read) is
  not shown as a FILE row.
- The Amcache hive is not built by the artifact builder, so the sample reads
  AmcacheParser-shaped CSV files instead of a hive. The SHA1 still comes from
  Amcache.
- The row directly before a read-back is the host command twin, not the web
  command row; the web command row is one row earlier.

The full list with reasons is in `tests/FULL-CHAIN-GAPS.md`.
