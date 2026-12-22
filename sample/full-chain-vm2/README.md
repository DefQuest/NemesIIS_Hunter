# Second-generation VMware lab sample

This is the output of NemesIIS Hunter v4.2 on the 2026-12-22 isolated
`elhawamdeya.com` lab run (WEB01 + FILE01 + Kali on a host-only network).

Paths are shortened to `D:\lab` and `D:\tools`; lab passwords and machineKey
values are replaced with placeholders. The 4 GB memory image is not included;
its SHA-256 and the Volatility 3 summaries are in `WEB01/run-metadata.json`
and `WEB01/volatility/`.

Open `WEB01/Summary.txt` first, then `WEB01/Timeline.csv`,
`WEB01/Attack_Timeline.html`, `WEB01/Host_Events.csv`,
`WEB01/File_History.csv`, `WEB01/Lateral_Movement.csv` and
`WEB01/Hayabusa_Alerts.csv`. Key results:

- 25 `.compiled` files read, 15 exact matches; attacker `45.39.198.18` sent
  15 attack requests and ran 10 commands as SYSTEM (`200 x13, 500 x2`).
- 17 MITRE ATT&CK techniques confirmed; Timeline has 15 web, 44 host and
  45 file rows plus 3,096 host findings in `Host_Events.csv`.
- `Lateral_Movement.csv` has 24 rows for FILE01: `Administrator` type 3 logons,
  remote processes and the `UpdSvc` service install (7045).
- Volatility 3 found three RWX VADs in `w3wp.exe` (PID 4460) and the attacker
  TCP connection; memory string scan found `VirtualPathProviderMemoryShell`,
  `GodzillaMemoryShellProject` and the derived shell key.
