#!/usr/bin/env python3
"""Chunked ASCII/UTF-16LE marker scan of the VMware memory image (Kali side)."""
import sys
from pathlib import Path
IMG = Path('/home/kali/lab/memory.vmem')
needles = [
    'VirtualPathProviderMemoryShell',
    'GodzillaMemoryShellProject',
    'RegisterVirtualPathProviderInternal',
    '3c6e0b8a9c15224a',
    'GetCacheKey',
]
raw = [n.encode() for n in needles]
wide = [n.encode('utf-16le') for n in needles]
stats = {n: [0, 0, None, None] for n in needles}
CHUNK = 64 * 1024 * 1024
OVER = 128
prev = b''
base = 0
with IMG.open('rb') as f:
    while True:
        b = f.read(CHUNK)
        if not b:
            break
        data = prev + b
        start = base - len(prev)
        for n, r, w in zip(needles, raw, wide):
            c = data.count(r)
            if c:
                stats[n][0] += c
                if stats[n][2] is None:
                    stats[n][2] = start + data.find(r)
            c2 = data.count(w)
            if c2:
                stats[n][1] += c2
                if stats[n][3] is None:
                    stats[n][3] = start + data.find(w)
        prev = data[-OVER:]
        base += len(b)
print(f'image={IMG} size={IMG.stat().st_size}')
for n in needles:
    a, w, ao, wo = stats[n]
    print(f'{n}: ascii_hits={a} first_ascii_offset={ao} utf16le_hits={w} first_utf16le_offset={wo}')
