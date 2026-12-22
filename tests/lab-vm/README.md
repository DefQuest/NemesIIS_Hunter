# NemesIIS Hunter VMware lab

This folder holds the PowerShell/Bash/Python sources for the isolated VMware
Lab. The current (second-generation) lab reproduces the full attack chain on
real Windows machines and Kali, including a real Godzilla `.NET` memory shell,
memory capture with Volatility 3, lateral movement to FILE01, machineKey theft,
IT.Hassan remediation, and forged-cookie re-entry.

| Machine | Role | Address |
|---|---|---|
| **WEB01** | Windows Server 2022, IIS, `elhawamdeya.com` (bilingual site, Forms auth, `Lab.aspx`) | `45.39.198.5` |
| **FILE01** | Windows Server 2022 file server (`Finance` share, `lab_admin`) | `45.39.198.6` |
| **Kali** | Attacker, Godzilla client, payload server, dump transfer, Volatility 3 | `45.39.198.18` |
| Host VMnet1 | Host-only network, no gateway/NAT | `45.39.198.1/24` |

The older first-generation scripts (`Invoke-LabRun.ps1`,
`Setup/Install-*.ps1`, `Setup/Lab.aspx`, the `10.0.0.x` steps) are retained
for the original run; see `RUN-LOG.md` sections 1-10. The current flow is
driven by `Invoke-LabRun2.ps1`.

## What stays out of the repository

Operator files remain under `G:\Vms\NemesIIs_Lab` and are never committed:

- `Build\Lab.config.psd1` (lab passwords, VM paths, tool ISO path)
- `Unattend\autounattend-*.xml`
- `Build\Site\keys.json` and deployed `web.config` with machineKeys
- `Build\Godzilla\VirtualPathProviderMemoryShell.cs` (upstream memory-shell
  source plus the documented compatibility line used by the 4.0.1 client)
- `Build\CookieForge\*.exe`, `Build\KAPE\kape.exe`, `godzilla.jar`,
  KAPE runs, Sysmon64/zip, boot ISOs, VM disks/snapshots, and all raw evidence
  or memory images

The lab page `Lab.aspx` only runs a fixed table of lab steps selected by
`?step=N`; it never builds a command from request input. The memory shell is
the real `BeichenDream/GodzillaMemoryShellProject.NET` VirtualPathProvider
provider, used only inside this isolated lab. `godzilla-client.js` drives the
official Godzilla 4.0.1 client classes through `jjs`/Xvfb.

## Included sources

- `Set-LabNetwork.ps1`, `Set-Clock.ps1`, `Prep-WEB01.ps1`, `Prep-FILE01.ps1`
- `Invoke-LabRun2.ps1` and `Kali/kali-run2.sh.in`
- `Site/Deploy-Web01Site.ps1`, `Site/Deploy-Site.ps1`, `Site/Patch-Site.ps1`,
  `Site/Set-LabIp.ps1`, `Site/Switch-GuestsToNewNet.ps1`, `Site/elhawamdeya/*`
  (the site `Lab.aspx` stays in the operator's excluded lab copy because host
  antivirus blocked copying it into the repository; do not bypass or rename it)
- `Godzilla/godzilla-client.js`, `CookieForge/ForgeCookie.cs`
- `Capture-Memory.ps1`, `Pause-Lab.ps1`, `Resume-Lab.ps1`
- `Collect-Run2.ps1`, `Run-KAPE.cmd`, `Assemble-Run2.py`
- `Traffic/generate_background.py`
- `Volatility/run-vol3.sh`, `Volatility/scan-mem-strings.py`,
  `Volatility/godzilla-memshell.yar`
- `Publish-Sample-Run2.py` (sanitized sample under `sample/full-chain-vm2/`)
- legacy first-generation `Invoke-LabRun.ps1`, bootstrap/setup scripts,
  `Analyze-Memory.ps1`, `Setup\Collect-Evidence.ps1`, `Setup\Read-RawMft.ps1`,
  `Setup\Sysmon-Lab.xml`, `Kali\serve.py`, `Kali\kali-attack.sh.in`

## Requirements

- VMware Workstation 17.5.2 or recent (`vmrun.exe`, `vmware-vdiskmanager.exe`).
- VMnet1 as host-only `45.39.198.0/24` with host `45.39.198.1/24` and no
  gateway/NAT (`Set-LabNetwork.ps1` runs as administrator).
- Windows Server 2022 Evaluation ISO (`Windows Server 2022 SERVERSTANDARD`)
  and Windows Server 2022 guests with Sysmon v15.x running.
- Kali with Python 3, curl, Java 11, Xvfb, official Godzilla 4.0.1
  `godzilla.jar`, and under `~/Desktop/volatility3-2.26.0` the Volatility 3
  framework with a matching Windows Server 2022 build 20348 symbol table.
- Operator tools (`Eric suite net10`, Hayabusa 4.5.2, KAPE) under the lab
  tools folder `H:\winwows disk forewnsics tools` (the spelling is intentional).
- Keep all temporary work, raw evidence and tool output under the excluded lab
  root `G:\Vms\NemesIIs_Lab`. Do not change or bypass antivirus settings.

## Current run order

All commands run from the lab `Build` folder.

1. **Network**: elevated `.\Set-LabNetwork.ps1` sets host VMnet1 to
   `45.39.198.1/24`. Guests use `45.39.198.5`, `.6`, `.18` with no gateway.
2. **Deploy site**: `.\Site\Deploy-Web01Site.ps1` copies the bilingual
   `elhawamdeya.com` site plus helpers to WEB01 and runs `Deploy-Site.ps1`.
   `Patch-Site.ps1` is the IT.Hassan remediation helper.
3. **Clock**: schedule `Set-Clock.ps1` on both guests (or set clocks) close to
   host UTC, and set Kali UTC. After long snapshots guests can lag the host;
   the tool measures file-time offsets.
4. **Run**: `.\Invoke-LabRun2.ps1` (optional `-WhatIf`) runs the 15 fixed
   attack steps, Godzilla `init/isAlive/whoami` and `web.config` theft at
   +02:40, a live VMware snapshot memory capture at +03:20, IT.Hassan backup /
   page removal / password reset / app-pool recycle (machineKey unchanged) at
   +14:00, Godzilla after-patch check (`init=false`), and forged
   `.ASPXAUTH_ELH` cookie re-entry at +15:30. Log: `Logs\run2-log.txt`.
5. **Collect**: `.\Collect-Run2.ps1` runs KAPE (`$J`, `$Max`, Amcache, SRUDB,
   registry) and `Setup\Collect-Evidence.ps1` on both guests and copies
   evidence to `Evidence\`.
6. **Assemble**: in WSL/Linux run `python3 Assemble-Run2.py`. It extracts
   evidence to `Run2\Evidence`, preserves archive timestamps, and runs
   `generate_background.py` to build the 15,000-row synthetic training log
   (RFC 5737 addresses only) combined with the genuine raw rows in
   `Run2\Training`.
7. **Memory**: copy WEB01 `memory.vmem`/`memory.vmsn` to Kali and archive the
   snapshot name; run `Volatility/run-vol3.sh` and
   `Volatility/scan-mem-strings.py` on Kali. Results are kept under
   `Results\WEB01\vol3`.
8. **Analyze**: run NemesIIS Hunter on `Run2\Evidence\WEB01\C` with
   `-IisLogPath Run2\Training` and `-OutputDir Run2\Results\WEB01` (tools path
   `H:\winwows disk forewnsics tools\Eric suite net10`, Hayabusa 4.5.2).
   The output includes `Lateral_Movement.csv`/`.json` and the `Host` column
   from `cs-host`.
9. **Publish sample**: `python3 Publish-Sample-Run2.py` copies a sanitized
   subset to `sample/full-chain-vm2`, shortening paths and replacing lab
   passwords/machineKeys.

## Reset and removal

- `.\Pause-Lab.ps1` / `.\Resume-Lab.ps1` safely suspend and resume VMs across
  host shutdown; see `RUN-LOG.md` for the run details.
- `.\Reset-LabVMs.ps1` reverts WEB01 and FILE01 to `Clean` and Kali to its
  baseline snapshot, then starts them. Verify Kali's VMnet1 adapter and guest
  clocks afterwards.
- `.\Remove-LabVMs.ps1` stops and deletes WEB01 and FILE01; `Build`, `Logs`,
  `Evidence`, `Results` remain.

## Notes and limits

- The live run keeps `Lab.aspx` step 8 (`certutil`) and step 16 (`bitsadmin`)
  returning HTTP 500 because guest process creation is denied
  (`Win32Exception 0x80004005`); Windows Security 4688 still logs the command
  line, so the tool shows the commands and T1197. Do not bypass antivirus or
  change host policy to hide this.
- On one attempt Windows Defender on WEB01 blocked the BITS command line
  (`Trojan:Win32/BITSAbuse.AS`, event 1117) and removed `Lab.aspx` from the
  guest site. Host Kaspersky also returned HTTP 499 for host-side requests to
  Kali port 8000. Workaround used only in-guest loopback checks; antivirus
  settings were not changed.
- `windows.vadyarascan` currently segfaults under yara-python 4.5.0 in Kali;
  memory validation uses `windows.malfind`, `vadinfo`, `dlllist`, `netscan`
  and the chunked ASCII/UTF-16LE marker scan (`scan-mem-strings.py`).
- Snapshot capture leaves the VM running; after long captures guest clocks and
  event times can lag the host. IT.Hassan patch and re-entry happen after the
  snapshot and show that drift; pre-snapshot attack timing is coherent.
- Known gaps and environment limits are tracked in `tests/FULL-CHAIN-GAPS.md`;
  run details are in `RUN-LOG.md`.
