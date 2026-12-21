# Full-chain VM lab — live results

Tool output from the real lab run on 2026-12-21 (T0 23:24:02 UTC, finished
23:34:43 UTC), copied from `G:\Vms\NemesIIs_Lab\Results\WEB01`. Local paths
were replaced with `D:\lab`; the lab passwords that appeared in command lines
were replaced with `<lab_admin-password>` / `<admin-password>` / `<kali-password>`.
The full narrative, build notes and buckets are in
`tests/lab-vm/RUN-LOG.md`; the repository copy of the lab scripts is in
`tests/lab-vm/`.

## Result in one look

- **WEB01** (the only machine with IIS logs and planted `.compiled` pages):
  21 `.compiled` files read, 19 with injected content; all 19 matched `Exact`;
  0 unmatched requests.
- **Attackers:** `10.0.0.102` (A, 15 attack requests, 10 commands) and
  `10.0.0.101` (B, 4 attack requests, 2 commands). Both show `Commands ran as
  SYSTEM` because `DefaultAppPool` was configured as LocalSystem in the lab
  (the scenario text expected B as `Commands ran`).
- **MITRE:** 18 confirmed techniques, including T1059.001 / T1027.010 encoded
  PowerShell, T1560.001 archive, T1136.001 local account, T1543.003 service,
  T1003.002 SAM, T1197 BITS, T1686.003 firewall and T1685.005 log clear.
- **Attack graph:** `Attack_Timeline.html` (499 items).

## Included files

- `WEB01/Summary.txt`, `Attackers.csv`, `Timeline.csv`, `Host_Events.csv`,
  `File_History.csv`, `All_Compiled_Files.csv`, `MITRE_Techniques.csv`,
  `Hayabusa_Alerts.csv`, `Hayabusa_Raw.csv`, `Unmatched_Requests.csv`,
  `By_IP/`, `Attack_Timeline.html`, and the MFTECmd console log.
- `WEB01/memory-marker.txt` and `WEB01/volatility-steps.txt`: memory capture
  marker scan (50 hits; `memory.vmem` and the 477 MB `memory-strings.txt` stay
  under `G:\Vms\NemesIIs_Lab`) and the documented, not-run Volatility 3 step.
- `FILE01-tool-console.txt`: the FILE01 tool reported no attack found (no
  `.compiled` files or IIS logs on FILE01; its event logs alone do not seed
  attacker IPs). Its eight `.evtx` files were also added under
  `Evidence\WEB01\C\Windows\System32\winevt\Logs\FILE01\` for the combined
  WEB01 run.

## Deliberately not copied here (too large, kept under `G:\Vms\NemesIIs_Lab`)

- `Evidence\WEB01\memory.vmem` (4 GB) and `Results\WEB01\memory-strings.txt`.
- `Results\WEB01\MFTECmd\20261221234235_MFTECmd_$MFT_Output.csv` (57 MB raw
  MFTECmd CSV; its console log is included).

## Live differences / gaps

- Steps 8 (`certutil`) and 16 (`bitsadmin`) returned HTTP 500 with
  `Win32Exception: Access is denied` at `Process.Start`; the child command
  lines still appeared in Security 4688 and the timeline, but `c.dat` and
  `bits.exe` were not created.
- Step 5's remote copy/service creation on FILE01 did not produce `UpdSvc`
  because Windows remote UAC denies the local `lab_admin` account the admin
  share; WEB01's WEB COMMAND and `sc.exe` rows show A's address, no FILE01
  service event exists.
- Live Amcache.hve was locked and skipped; `$J` was not collected (known gap).
  The live run has no HTTP.sys refused request or attacker-C requests, so
  `Unmatched_Requests.csv` is empty and the sample's refused/C checks remain
  fabricated-only.
- Security.evtx carries a coverage warning after the post-snapshot clock
  correction; missing events prove nothing.

Reproduce the analysis from `G:\Vms\NemesIIs_Lab`:
`.\NemesIIS_Hunter.ps1 -Path .\Evidence\WEB01 -ToolsPath 'H:\winwows disk forewnsics tools\Eric suite net10' -HayabusaPath 'H:\winwows disk forewnsics tools\hayabusa-4.5.2\hayabusa-4.5.2-win-x64.exe' -OutputDir .\Results\WEB01`
