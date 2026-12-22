#!/bin/bash
exec > /home/kali/lab/vol3-run.log 2>&1
set -u
OUT=/home/kali/lab/vol3
rm -rf "$OUT"; mkdir -p "$OUT"
cd /home/kali/Desktop/volatility3-2.26.0
IMG=/home/kali/lab/memory.vmem
run() { name="$1"; shift; echo "=== $name start $(date -u +%FT%TZ)"; cd /home/kali/Desktop/volatility3-2.26.0; timeout 1200 python3 vol.py -f "$IMG" "$@" > "$OUT/$name.txt" 2>&1; rc=$?; echo "$name exit=$rc bytes=$(stat -c%s "$OUT/$name.txt" 2>/dev/null || echo 0)"; }
run windows.info windows.info
run windows.pslist windows.pslist
PIDS=$(python3 - <<'PY'
import re
pids=[]
for line in open('/home/kali/lab/vol3/windows.pslist.txt', errors='replace'):
    parts=line.split()
    if len(parts) >= 3 and parts[2].lower() == 'w3wp.exe' and parts[0].isdigit():
        pids.append(parts[0])
print(' '.join(dict.fromkeys(pids)))
PY
)
echo "W3WP_PIDS=$PIDS"
run windows.pstree windows.pstree
run windows.cmdline windows.cmdline
run windows.netscan windows.netscan
if [ -n "$PIDS" ]; then
  cd "$OUT"
  echo "=== windows.malfind start $(date -u +%FT%TZ)"
  timeout 1200 python3 /home/kali/Desktop/volatility3-2.26.0/vol.py -f "$IMG" windows.malfind --pid $PIDS --dump > "$OUT/windows.malfind.txt" 2>&1
  echo "windows.malfind exit=$? bytes=$(stat -c%s "$OUT/windows.malfind.txt" 2>/dev/null || echo 0)"
  run windows.vadinfo windows.vadinfo --pid $PIDS
  run windows.dlllist windows.dlllist --pid $PIDS
  echo "=== windows.vadyarascan start $(date -u +%FT%TZ)"
  cd /home/kali/Desktop/volatility3-2.26.0
  timeout 1200 python3 vol.py -f "$IMG" windows.vadyarascan --pid $PIDS --yara-file /home/kali/lab/godzilla-memshell.yar > "$OUT/windows.vadyarascan.txt" 2>&1
  echo "windows.vadyarascan exit=$? bytes=$(stat -c%s "$OUT/windows.vadyarascan.txt" 2>/dev/null || echo 0)"
  cd /home/kali/lab
  echo "=== memory-string-hits start $(date -u +%FT%TZ)"
  timeout 600 python3 /home/kali/lab/scan-mem-strings.py > "$OUT/memory-string-hits.txt" 2>&1
  echo "memory-string-hits exit=$? bytes=$(stat -c%s "$OUT/memory-string-hits.txt" 2>/dev/null || echo 0)"
fi
echo "DONE $(date -u +%FT%TZ)"
df -h / | tail -1
