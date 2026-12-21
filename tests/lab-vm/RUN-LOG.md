# NemesIIS Hunter VM lab — RUN-LOG

Date: 2026-12-21/22 (host local EET = UTC+2; all evidence times below are UTC unless noted).
Lab root: `G:\Vms\NemesIIs_Lab` (all work kept inside this excluded folder; no antivirus settings changed).

## 1. Versions / machines

- Host: Windows 10 Enterprise 22H2, VMware Workstation 17.5.2 build-23775571 (`vmrun.exe` 1.17.0 / 17.5.2).
- WEB01: Windows Server 2022 Standard **Evaluation** (Desktop Experience), image NAME `Windows Server 2022 SERVERSTANDARD`, OS build 10.0.20348, Windows PowerShell 5.1.20348.558, Sysmon v15.31 (`Sysmon64` service + `SysmonDrv` driver).
- FILE01: same OS/Sysmon, `lab_admin` local admin, `Finance` SMB share with 5 files.
- Kali: Kali Linux 2022.1 (`kali-linux-2022.1-vmware-amd64`, kernel 6.8.11-amd64), open-vm-tools 2:12.3.0-1, Python 3.11.8, curl 8.5.0, address `10.0.0.102` on VMnet1 plus second attacker address `10.0.0.101` on eth0.
- Tools: MFTECmd 2026.11.1, Hayabusa 4.5.2, `strings64.exe` v2.54; Volatility 3 present only as an archive (not executed).

## 2. Build

Final successful unattended install:
- `Build-LabVMs.ps1` started 2026-12-21 15:51:55 local. Disks: 40 GB growable SCSI, 4 GB RAM WEB01 / 2 GB FILE01, 2 vCPU each, VMnet1 custom, LSI Logic SAS (`lsisas1068`).
- WEB01 first-logon setup finished 16:05:32 UTC (script restarted; builder observed 16:06:03).
- FILE01 first-logon setup finished 17:22:44 UTC (after the script fix below); snapshots `Clean` taken for both. Snapshot time 17:30–17:32 local.
- Effective install from 15:51:55 to 17:22:44 local (about 1 h 31 min including the fix pause); WEB01 itself about 14 min.

Problems found and fixed during the build:
1. Power-on failed with `No PCIe slot available for SCSI0` / `Unable to allocate a PCI SCSI adapter` (HW 21 needs PCIe root-port bridge entries). Added `pciBridge0/4–7` entries like the Kali VM.
2. Windows Server 2022 Setup showed "No images are available". The ISO is Evaluation (`SSS_X64FREE_EN-US_DV9`); image names are `Windows Server 2022 SERVERSTANDARD` and `...SERVERSTANDARDCORE`, not `Windows Server 2022 Standard (Desktop Experience)`. Updated both unattend files; removed the unmatched KMS setup key from unattend/config (evaluation media needs none); rebuilt both boot ISOs.
3. `<DiskConfiguration>` failed with `lsilogic` (WinPE lacks that driver); restored `lsisas1068` with PCIe bridges and recreated disks.
4. FILE01's first-logon script stopped at Sysmon because `C:\Lab` was never created there; added `C:\Lab`, made the script idempotent, fixed Sysmon stderr handling under `$ErrorActionPreference='Stop'`, reran it, completed setup at 17:22:44.
5. Host went to sleep/VMware stopped all three VMs; cleared stale `.lck`, reverted WEB01/FILE01 to `Clean`, restarted all; Kali's VMnet1 fix was kept.
6. After snapshot revert the Windows guests' clocks were ~3 hours behind UTC and Kali was ~9 s out. Corrected before the final run: WEB01 set to 23:18:54 UTC and FILE01 to 23:22:37 UTC (temporary scheduled task with `Set-Date`); Kali set with `sudo date -u -s` to 23:15:43 UTC and confirmed within 1 s of host (`datetime` check printed 23:23:14 vs host 23:23:12).

## 3. Health checks before the final run

- `vmrun list`: WEB01, FILE01 and Kali all running.
- WEB01: ports 80 and 445 reachable; `Lab.aspx?step=0` → `STEP UNKNOWN`; maintenance step 20 → `OK 20`; step 21 → `OK 21`; updated page compiles (it generates encoded PowerShell at runtime and includes the lab-safe memory mock).
- FILE01 (checked via scheduled task and SMB): hostname `FILE01`; `Sysmon64` = Running; `SysmonDrv` = Running; `sysmon-exe=True`; `lab_admin=True`; administrators = `FILE01\Administrator; FILE01\lab_admin`; `Finance` share with 5 files; IPv4 `10.0.0.6`; port 445 reachable; `SetupDone.txt` = `FILE01 2026-12-21T17:22:44.4917765+00:00`.
- Kali: `getGuestIPAddress` = 10.0.0.102; guest operations succeed; eth0 has 10.0.0.102/24 and 10.0.0.101/24; `serve.py` answered port 8000.
- `Test-Lab.ps1` (after fixing its SMB check) → all four lines PASS.

## 4. Final attack run (T0 = 2026-12-21 23:24:02 UTC; ended 23:34:43 UTC)

`Invoke-LabRun.ps1 -Kali 10.0.0.102`:
- Deployed updated `Lab.aspx` with the real Kali address, enabled maintenance step 20, copied `payload.bin` to `C:\Lab\payload.bin`, and started `serve.py` on Kali.
- Planted 19 `.compiled` pages under `\\10.0.0.5\C$\Windows\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files\root\cd1\ef6\` with Code C / Code R shapes and UTC times = T0 + offset.
- Kali sent 19 step requests (15 from 10.0.0.102; 4 from 10.0.0.101), 1 `/updates.aspx?t=c2`, and 12 fixed noise probes; script finished at 23:34:43 UTC (T0 + 10:41).

Kali-side results (`Evidence\Kali\kali-log.txt`, `serve.log`, `loot\1-up.bin`):
- A (10.0.0.102): 15 step requests — 13 × HTTP 200 and 2 × HTTP 500 (step 8 at 23:25:07, step 16 at 23:26:22). Twelve noise probes got 403/404/200 as expected.
- B (10.0.0.101): 4 step requests, all HTTP 200; `/updates.aspx?t=c2` (10:41) returned 200; live web shell check `GET /updates.aspx?t=verify` later returned `NEMESIIS-WS-verify` (HTTP 200).
- Payload server: `GET /payload.bin` from 10.0.0.5 and `PUT /up` from 10.0.0.5 → 722 bytes saved as `/home/kali/lab/loot/1-up.bin` (ZIP containing `staging\finance1.txt` … `finance5.txt`).
- Run log: `Logs\run-log.txt`; earlier aborted/partial attempts preserved as `Logs\run-log-attempt*.txt`.

## 5. Evidence collection

- `Evidence\WEB01\collect.zip` 16,070,282 bytes (from `\\10.0.0.5\C$\Lab\collect.zip`); `Evidence\FILE01\collect.zip` 13,250,258 bytes (first copy was truncated while FILE01 was still compressing; recopied after the size settled).
- Expanded WEB01 into `Evidence\WEB01\C\...` in the layout the tool expects; expanded FILE01 event logs into `Evidence\FILE01\Windows\System32\winevt\Logs\`. FILE01's event logs were also copied under `Evidence\WEB01\C\Windows\System32\winevt\Logs\FILE01\` so one tool run can correlate both machines (the tool reads `.evtx` recursively).
- WEB01 evidence contents checked:
  - `Security.evtx`, `Microsoft-Windows-Sysmon%4Operational.evtx` (64 MB), PowerShell/Bits/TaskScheduler/System/Application/Windows PowerShell logs.
  - IIS log `C:\inetpub\logs\LogFiles\W3SVC1\u_ex261221.log`, HTTPERR log.
  - `$MFT` 101,711,872 bytes (signature `FILE` via `Read-RawMft.ps1`); `Amcache.hve` NOT copied — collector recorded `The process cannot access the file ... because it is being used by another process`.
  - 21 `.compiled` files in Temporary ASP.NET Files: 19 planted (`root\cd1\ef6\default.aspx.*.compiled`) and 2 ordinary (`lab.aspx.cdcab7d2.compiled`, `updates.aspx.cdcab7d2.compiled`).
- Kali evidence: `Evidence\Kali\kali-evidence.tgz` plus `serve.log`, `kali-log.txt`, `b-alias.txt`; `loot\1-up.bin` 722 bytes.
- FILE01 `missing-logs.txt`: same locked Amcache message; no missing event logs.

## 6. Tool results — WEB01

Command:
`.\NemesIIS_Hunter.ps1 -Path G:\Vms\NemesIIs_Lab\Evidence\WEB01 -ToolsPath 'H:\winwows disk forewnsics tools\Eric suite net10' -HayabusaPath 'H:\winwows disk forewnsics tools\hayabusa-4.5.2\hayabusa-4.5.2-win-x64.exe' -OutputDir G:\Vms\NemesIIs_Lab\Results\WEB01`

- Files: 21 read, 19 with injected content; Matches `Exact 19`, others 0; `Unmatched requests 0`; First/last `2026-12-21 23:23:54 / 23:34:33`.
- Attackers: **2 IP(s) tried, 2 ran commands**
  - `10.0.0.102`: **Commands ran as SYSTEM**, 23:23:54–23:27:03, 15 attack requests, **10 commands**, 15 files created, status codes `200 x13, 500 x2`.
  - `10.0.0.101`: **Commands ran as SYSTEM**, 23:33:53–23:34:33, 4 attack requests, **2 commands**, 4 files created, `200 x4`.
  - No fabricated/noise IP appears among attackers. `198.51.100.50` and `192.0.2.10` appear in 0 timeline rows.
- MITRE: 18 confirmed techniques; A includes T1059.001/T1027.010 (encoded PowerShell), T1560.001 (Compress-Archive), T1543.003, T1136.001, T1003.002, T1197 (BITS), T1686.003 (firewall), T1070.004, T1685.005 (log clear), T1190 etc.; B includes T1190, T1053.005, T1033, T1059.003.
- Timeline: 19 web rows, 238 host rows, 136 file rows (all 2023 host findings in Host_Events); attack graph 499 items saved as `Attack_Timeline.html`.
- Hayabusa: medium 105, high 70 (links: Caused by this command 55, Same event 63, Before the attack 9, No link found 8, etc.).
- File system: MFTECmd 2026.11.1; 29 files named in logs, 670 new/changed programs; 1 ASP.NET compile excluded; 3 command outputs (see FILE READ row); 20,255 Windows Update files left out. SHA1: 18 timeline rows from Sysmon; 0 from Amcache (skipped).
- Event findings: WEB COMMAND ACTIVITY 1777, WEB HELPER 85, WEB COMMAND 82, ATTACKER IP 36, POWERSHELL 10, ADDED TO A GROUP 11, KNOWN OUTPUT FILE 8, USER CREATED 3, ASP.NET ERROR ON ATTACK PAGE 2, SERVICE INSTALLED 1, LOG CLEARED 1, etc.
- Warnings (5): Security.evtx coverage warning for each machine (after clock correction), 2 events could not be parsed fully, 1 host action before first attack request (23:23:27), No `$J` data so deleted/renamed files cannot be followed.

### Expected live results vs actual

- Two real attackers with results: **yes** — 10.0.0.102 (`Commands ran as SYSTEM`, 15/10) and 10.0.0.101 (`Commands ran as SYSTEM`, 4/2). Difference: B is also SYSTEM because `DefaultAppPool` runs as LocalSystem; scenario text said "Commands ran".
- A's requests in order: **yes, 15 requests** in Timeline order `aaaa0001, 0002, 0003, 0004, 0005, 0006, 0007, 0008, 0010, 0011, 0012, 0013, 0015, 0014, 0009` (plan said 14 before the memory-shell row was added; 15 is correct).
- Step 5 web command with A's address: **yes** (the web `net use`/`sc` command and sc.exe rows carry 10.0.0.102). **UpdSvc from FILE01: no** — FILE01 has no `upd.exe`/`s.txt` and no 7045 event; SMB admin-share login as `FILE01\lab_admin` is denied by Windows remote UAC restrictions (`net use ... /user:FILE01\lab_admin` → Access denied), so the `copy`/`sc \\FILE01` part did not create the service. Bucket: scenario assumes lab_admin remote admin access; environment/UAC restriction.
- Step 12 B task command carries 10.0.0.101: **yes** (Timeline EdgeUpdate rows; task run event too).
- Step 7 upload in Kali loot and collection step with A's address: **yes** — `loot\1-up.bin` 722 bytes, `serve.log` PUT from 10.0.0.5, Timeline has curl -T host command with A.
- System log clear reported: **yes** — Timeline `LOG CLEARED`, Log: System.
- Refused and failed requests listed, none a timeline row: **not applicable to live run** — the runner sent no HTTP.sys refused request and no attacker-C requests; `Unmatched_Requests.csv` is empty (0); the two failed step responses (HTTP 500, steps 8 and 16) remain timeline rows because their page IDs matched. The refused request and attacker C exist only in the fabricated sample.
- Ordinary `Lab.aspx`/`updates.aspx` page files not listed as planted; planted 19 are: **yes** — All_Compiled_Files 21 read, 19 injected; ordinary `lab.aspx.cdcab7d2.compiled` and `updates.aspx.cdcab7d2.compiled` have `Injected=None`; timeline references only the 19 planted pages.
- Steps 8 and 16: HTTP 500 with `ASP.NET 1309` / `Win32Exception (0x80004005): Access is denied` at `Process.Start` (run-error.txt at 23:24:58 certutil, 23:26:13 cmd bitsadmin). Security 4688 still recorded certutil.exe and cmd.exe/bitsadmin command lines (the tool ties them to aaaa0008/aaaa0012; T1197 BITS confirmed; T1197 row count 2). `C:\Windows\Temp\c.dat` and `bits.exe` were not created. Bucket: host/OS process-creation policy limitation in the test VM; noted here rather than silently changing expected values.

## 7. Tool results — FILE01

Command:
`.\NemesIIS_Hunter.ps1 -Path G:\Vms\NemesIIs_Lab\Evidence\FILE01 -EventLogPath G:\Vms\NemesIIs_Lab\Evidence\FILE01\Windows\System32\winevt\Logs -OutputDir G:\Vms\NemesIIs_Lab\Results\FILE01`

Reported (exit 0): `No .compiled files were found. The results come from the IIS logs, event logs and file system only.` then `No IIS logs were found. Give the right folder with -IisLogPath.` and `[!] No attack was found: there are no .compiled files and no attack request in the IIS logs.` File01 event logs are present (8 `.evtx`) but without WEB01's compiled pages/IIS logs the tool cannot seed attackers from FILE01 alone. Console recorded in `Logs\tool-file01-console.txt`; no `Results\FILE01\Summary.txt` was produced.

## 8. Memory capture / analysis

- `Capture-Memory.ps1` suspended WEB01 at 01:40:01 local, saved `Evidence\WEB01\memory.vmem` (4,294,967,296 bytes, SHA-256 `2E515128A9B9E09173FFA954420004E5B4BED43D46E2B3A37DB76D0D796F9447`), and resumed WEB01 at 01:41:32.
- `Analyze-Memory.ps1` ran `strings64.exe` v2.54 on the image: **marker `NEMESIIS-MEMSHELL-LAB-2026-1115` found — 50 hits** (first 50 listed; strings output `memory-strings.txt` 477 MB). `memory-marker.txt` includes the `Add-Type -TypeDefinition $s ...` line in `w3wp memory`.
- `volatility-steps.txt` records the not-executed Volatility 3 commands (`windows.pslist`, `windows.netscan`, `yarascan`) and the limitation: Volatility 3 is only an archive in the tools folder and no Windows Server 2022 symbol table exists locally; no symbol download was attempted.

## 9. Problems / buckets

- **Kaspersky:** Around 22:44:59–22:45:00 local Kaspersky logged `Blocked` / `PDM:Exploit.Win32.Generic` for `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` and `C:\Program Files\WSL\wsl.exe` while a remote scheduled-task health command was launched outside the excluded path. No antivirus settings were changed. Work was kept under `G:\Vms\NemesIIs_Lab` and later scheduled-task operations succeeded.
- **`Read-RawMft.ps1`:** fixed wrong NTFS volume-buffer offsets (20/32/40 → 44/56/64) and a UInt32 access-mask cast (`[uint32]2147483648`); verified `$MFT` signature `FILE`.
- **`Lab.aspx`:** maintenance step 20 enables the Remote Service Management firewall group; step 21 disables the public-profile firewall (needed for RPC on VMnet1). Steps 8/16 returned 500 due to `Process.Start` access-denied as above. The runner now plants `Code C`/`Code R` fragments (the first attempt used a write-text fragment, which made the tool show 0 commands; aborted and reset).
- **Schedule offsets:** initial `Invoke-LabRun.ps1` parsed `mm:ss` offsets as `hh:mm` (10:41 = 10 h 41 min); fixed with an explicit minutes+seconds parser. Template comment placeholder duplication also fixed.
- **Snapshot/revert:** `Lab.aspx` is read-only after boot-ISO copy; the runner/prep delete and replace it with the deployed page. `Amcache.hve` locked live; `$J` not collected by design.
- **Clock:** final run still has median compiled-vs-IIS gap of -8 s (the tool reports 0 offset; both attackers/commands aligned); no manual clock offset needed.

## 10. Known gaps

See `tests/FULL-CHAIN-GAPS.md` (updated with the live-lab notes below).
