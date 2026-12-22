#!/usr/bin/env python3
"""Assemble the second-generation run evidence tree for NemesIIS Hunter and
generate the synthetic training-day IIS log (raw log preserved untouched)."""
import calendar, json, os, shutil, sys, zipfile
from pathlib import Path

ROOT = Path('/mnt/g/Vms/NemesIIs_Lab')
RUN = ROOT / 'Run2'
if RUN.exists():
    shutil.rmtree(RUN)
EV = RUN / 'Evidence'
WEB = EV / 'WEB01'
FILE = EV / 'FILE01'
C = WEB / 'C'
for d in [C, FILE, RUN / 'Training', WEB / 'raw' / 'Lab', WEB / 'raw' / 'Backups', WEB / 'raw' / 'Site', FILE / 'raw' / 'Lab', FILE / 'raw' / 'Site']:
    d.mkdir(parents=True, exist_ok=True)

def zread(z, name):
    return z.read(name)

def write_bytes(path, data, mtime=None):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    if mtime is not None:
        try:
            os.utime(path, (mtime, mtime))
        except OSError:
            pass

def write_zip_member(z, info, path):
    try:
        ts = calendar.timegm(info.date_time)
    except Exception:
        ts = None
    write_bytes(path, z.read(info), ts)

def copy_tree_member(z, prefix, dest):
    prefix = prefix.replace('/', '\\').rstrip('\\') + '\\'
    for n in z.namelist():
        if not n.startswith(prefix) or n.endswith('\\'):
            continue
        rel = n[len(prefix):].replace('\\', '/')
        if not rel or rel.endswith('/'):
            continue
        write_bytes(dest / rel, z.read(n))

# --- WEB01 collect.zip ---
with zipfile.ZipFile(ROOT / 'Evidence/WEB01/collect.zip') as z:
    for info in z.infolist():
        n = info.filename
        if n.endswith('\\') or n.endswith('/'):
            continue
        rel = n.replace('\\', '/')
        if rel.startswith('collect/'):
            sub = rel[len('collect/'):]
        else:
            sub = rel
        low = sub.lower()
        if low.endswith('.evtx') and '/' not in sub:
            write_zip_member(z, info, C / 'Windows/System32/winevt/Logs' / sub)
        elif sub.startswith('IIS/'):
            write_zip_member(z, info, C / 'inetpub/logs/LogFiles' / sub[4:])
        elif sub.startswith('HTTPERR/'):
            write_zip_member(z, info, C / 'Windows/System32/LogFiles/HTTPERR' / sub[8:])
        elif sub.startswith('TempAspNet/'):
            write_zip_member(z, info, C / 'Windows/Microsoft.NET/Framework64/v4.0.30319/Temporary ASP.NET Files' / sub[11:])
        elif sub.startswith('inetsrv-config/'):
            write_zip_member(z, info, C / 'Windows/System32/inetsrv/config' / sub[15:])
        elif sub == '$MFT':
            write_zip_member(z, info, C / '$MFT')
        elif sub.startswith('Site/'):
            write_zip_member(z, info, WEB / 'raw/Site' / sub[5:])
            write_zip_member(z, info, C / 'inetpub/elhawamdeya' / sub[5:])
        elif sub.startswith('Lab/'):
            write_zip_member(z, info, WEB / 'raw/Lab' / sub[4:])
        elif sub.startswith('Backups/'):
            write_zip_member(z, info, WEB / 'raw/Backups' / sub[8:])
        elif sub == 'missing-logs.txt':
            write_zip_member(z, info, WEB / 'missing-logs.txt')

# --- FILE01 collect.zip (event logs go into WEB01 logs\FILE01 for one correlation run) ---
with zipfile.ZipFile(ROOT / 'Evidence/FILE01/collect.zip') as z:
    for info in z.infolist():
        n = info.filename
        if n.endswith('\\') or n.endswith('/'):
            continue
        rel = n.replace('\\', '/')
        sub = rel[len('collect/'):] if rel.startswith('collect/') else rel
        if sub.lower().endswith('.evtx') and '/' not in sub:
            write_zip_member(z, info, C / 'Windows/System32/winevt/Logs/FILE01' / sub)
        elif sub.startswith('Lab/'):
            write_zip_member(z, info, FILE / 'raw/Lab' / sub[4:])
        elif sub.startswith('Site/'):
            write_zip_member(z, info, FILE / 'raw/Site' / sub[5:])
        elif sub == 'missing-logs.txt':
            write_zip_member(z, info, FILE / 'missing-logs.txt')

# --- KAPE zips ---
for host, dest in [('WEB01', WEB), ('FILE01', FILE)]:
    zp = ROOT / f'Evidence/{host}/kape.zip'
    with zipfile.ZipFile(zp) as z:
        for info in z.infolist():
            n = info.filename
            if n.endswith('\\') or n.endswith('/'):
                continue
            rel = n.replace('\\', '/')
            if rel.startswith('kapeout/'):
                rel2 = rel[len('kapeout/'):]
            else:
                rel2 = rel
            write_zip_member(z, info, dest / 'kape' / rel2)
    if host == 'WEB01':
        # merge KAPE C:\ artifacts ($J, $Max, Amcache, SRU, hives) into C tree
        kc = WEB / 'kape/C'
        for p in kc.rglob('*'):
            if p.is_file():
                rel = p.relative_to(kc)
                dst = C / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(p, dst)
    for f in ['kape.log']:
        src = ROOT / f'Evidence/{host}/{f}'
        if src.exists():
            shutil.copy2(src, dest / f)

# --- Kali run2 evidence copy ---
shutil.copytree(ROOT / 'Evidence/Kali/run2', EV / 'Kali')
for f in ['kali-evidence.tgz', 'kali-log.txt', 'godzilla-result.txt', 'godzilla-after-patch-result.txt', 'reentry-body.txt', 'reentry-headers.txt']:
    src = ROOT / 'Evidence/Kali' / f
    if src.exists():
        shutil.copy2(src, EV / 'Kali' / f)

# --- locate raw IIS log and generate training-day combined log ---
iis_dir = C / 'inetpub/logs/LogFiles/W3SVC2'
raw_logs = sorted(iis_dir.glob('*.log'))
if not raw_logs:
    raise SystemExit('No raw IIS W3SVC2 log found')
raw = max(raw_logs, key=lambda p: p.stat().st_mtime)
training = RUN / 'Training'
cmd = [sys.executable, str(ROOT / 'Build/Traffic/generate_background.py'),
       '--raw', str(raw), '--out', str(training / 'elhawamdeya_training_day.log'),
       '--manifest', str(training / 'traffic-profile.json'),
       '--scanner-manifest', str(training / 'background-scanners.csv'),
       '--seed', '20261222']
import subprocess
print('RAW_LOG', raw)
print(subprocess.check_output(cmd, text=True))

# --- quick summary ---
files = [p for p in WEB.rglob('*') if p.is_file()]
print(json.dumps({
    'web_files': len(files),
    'has_MFT': (C / '$MFT').exists(),
    'has_J': (C / '$Extend/$J').exists(),
    'has_Amcache': (C / 'Windows/AppCompat/Programs/Amcache.hve').exists(),
    'has_SRUDB': (C / 'Windows/System32/SRU/SRUDB.dat').exists(),
    'event_logs_web01': len(list((C / 'Windows/System32/winevt/Logs').glob('*.evtx'))),
    'event_logs_file01': len(list((C / 'Windows/System32/winevt/Logs/FILE01').glob('*.evtx'))),
    'compiled_files': len(list(C.rglob('*.compiled'))),
    'raw_log': str(raw),
    'raw_rows': sum(1 for l in raw.read_text(errors='replace').splitlines() if l and not l.startswith('#')),
    'training_rows': sum(1 for l in (training / 'elhawamdeya_training_day.log').read_text(errors='replace').splitlines() if l and not l.startswith('#')),
}, indent=2))
