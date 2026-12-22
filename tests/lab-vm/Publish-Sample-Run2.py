#!/usr/bin/env python3
"""Copy the second-generation live run results into sample/full-chain-vm2,
normalizing lab paths and redacting lab passwords / machine keys."""
import json, shutil
from pathlib import Path

LAB = Path('/mnt/g/Vms/NemesIIs_Lab')
REPO = Path('/mnt/g/My_Channel/Github/NemesIIS-Hunter')
OUT = REPO / 'sample/full-chain-vm2'
RES = LAB / 'Run2/Results/WEB01'
if OUT.exists():
    shutil.rmtree(OUT)
(OUT / 'WEB01').mkdir(parents=True)

cfg_text = (LAB / 'Build/Lab.config.psd1').read_text(encoding='utf-8')
import re
def cfgval(name):
    m = re.search(r"%s\s*=\s*'([^']*)'" % name, cfg_text)
    return m.group(1) if m else ''
keys = json.loads((LAB / 'Build/Site/keys.json').read_text())
patch_text = (LAB / 'Build/Site/Patch-Site.ps1').read_text(encoding='utf-8')
m_new = re.search(r"'\$\{1\}([^']+?)\$\{2\}'", patch_text)
new_admin_password = m_new.group(1) if m_new else ''
redactions = {
    cfgval('AdminPassword'): '<admin-password>',
    cfgval('FileAdminPassword'): '<lab_admin-password>',
    cfgval('KaliPassword'): '<kali-password>',
    new_admin_password: '<new-admin-password>',
    keys.get('validationKey', ''): '<validationKey>',
    keys.get('decryptionKey', ''): '<decryptionKey>',
}
path_redactions = [
    ('G:\\\\Vms\\\\NemesIIs_Lab\\\\Run2', 'D:\\\\lab'),
    ('G:\\\\Vms\\\\NemesIIs_Lab', 'D:\\\\lab'),
    ('H:\\\\winwows disk forewnsics tools', 'D:\\\\tools'),
    ('H:\\\\KAli linux VMWARE', 'D:\\\\lab\\\\kali-vm'),
    ('H:\\\\VMware', 'D:\\\\tools\\\\VMware'),
    ('G:\\Vms\\NemesIIs_Lab\\Run2', 'D:\\lab'),
    ('G:\\Vms\\NemesIIs_Lab', 'D:\\lab'),
    ('G:/Vms/NemesIIs_Lab/Run2', 'D:/lab'),
    ('G:/Vms/NemesIIs_Lab', 'D:/lab'),
    ('H:\\winwows disk forewnsics tools', 'D:\\tools'),
    ('H:\\KAli linux VMWARE', 'D:\\lab\\kali-vm'),
    ('H:\\VMware', 'D:\\tools\\VMware'),
]
def clean_text(s):
    for a, b in path_redactions:
        s = s.replace(a, b)
    for a, b in redactions.items():
        if a:
            s = s.replace(a, b)
    return s

def copy_clean(src, dst):
    dst.parent.mkdir(parents=True, exist_ok=True)
    if src.suffix.lower() in ('.txt', '.csv', '.html', '.htm', '.json', '.log', '.md', '.yar'):
        raw = src.read_bytes()
        txt = raw.decode('utf-8-sig', errors='replace')
        txt = clean_text(txt)
        dst.write_bytes(('\ufeff' + txt).encode('utf-8') if raw.startswith(b'\xef\xbb\xbf') else txt.encode('utf-8'))
    else:
        shutil.copy2(src, dst)

for name in ['Summary.txt', 'Attackers.csv', 'Timeline.csv', 'Host_Events.csv', 'File_History.csv',
             'All_Compiled_Files.csv', 'MITRE_Techniques.csv', 'Hayabusa_Alerts.csv', 'Hayabusa_Raw.csv',
             'Unmatched_Requests.csv', 'Lateral_Movement.csv', 'Attack_Timeline.html']:
    src = RES / name
    if src.exists():
        copy_clean(src, OUT / 'WEB01' / name)
for sub in ['By_IP', 'MFTECmd', 'AmcacheParser']:
    src = RES / sub
    if src.exists():
        for p in src.rglob('*'):
            if not p.is_file() or p.suffix.lower() not in ('.csv', '.txt'):
                continue
            if sub == 'MFTECmd' and 'ConsoleLog' not in p.name:
                continue
            if sub == 'AmcacheParser' and not ('ConsoleLog' in p.name or 'ProgramEntries' in p.name or 'AssociatedFileEntries' in p.name):
                continue
            copy_clean(p, OUT / 'WEB01' / sub / p.relative_to(src))
# Volatility 3 outputs
vol = LAB / 'Results/WEB01/vol3'
if vol.exists():
    for p in sorted(vol.rglob('*')):
        if p.is_file() and p.suffix.lower() in ('.txt', '.log', '.yar'):
            copy_clean(p, OUT / 'WEB01/volatility' / p.relative_to(vol))
# Lab metadata (no keys/passwords)
meta = {
    'memory_sha256': {},
    'capture_log_tail': [],
}
capture_log = (LAB / 'Logs/memory-capture.txt').read_text(errors='replace').splitlines()
start = 0
for i, line in enumerate(capture_log):
    if 'vmrun ' in line:
        start = i
for line in capture_log[start:]:
    if 'Copied memory.vmem' in line and 'SHA256' in line:
        meta['memory_sha256']['memory.vmem'] = line.split('SHA256')[-1].strip()
    if 'Copied memory.vmsn' in line and 'SHA256' in line:
        meta['memory_sha256']['memory.vmsn'] = line.split('SHA256')[-1].strip()
meta['capture_log_tail'] = [clean_text(x) for x in capture_log[start:start + 10]]
(OUT / 'WEB01/run-metadata.json').write_text(json.dumps(meta, indent=2), encoding='utf-8')
(OUT / 'README.md').write_text('''# Second-generation VMware lab sample

This is the output of NemesIIS Hunter v4.2 on the 2026-12-22 isolated
`elhawamdeya.com` lab run (WEB01 + FILE01 + Kali on a host-only network).

Paths are shortened to `D:\\lab` and `D:\\tools`; lab passwords and machineKey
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
''', encoding='utf-8')
print('published to', OUT)
for p in sorted(OUT.rglob('*')):
    if p.is_file():
        print(p.relative_to(OUT), p.stat().st_size)
