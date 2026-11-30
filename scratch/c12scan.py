#!/usr/bin/env python3
"""Scratch, read-only: every BL to the class allocators (0x901b3b7a / 0x901b3b30) whose class arg (r1)
is set to the given class in the preceding instructions; prints the size arg (r2) setup.
Usage: python3 -I scratch/c12scan.py <class>"""
import struct
import sys
import numpy as np
import capstone as cs
B = 0x90020000
raw = open("fw/dec/D7200_0104/2_b1230_104.bin", "rb").read()
cls = int(sys.argv[1], 0)
d = np.frombuffer(raw, dtype=np.uint8)
n = (len(d) - 4) // 2
h1 = d[0:2 * n:2].astype(np.int64) | (d[1:2 * n + 1:2].astype(np.int64) << 8)
h2 = np.roll(h1, -1)
isbl = ((h1 & 0xF800) == 0xF000) & ((h2 & 0xD000) == 0xD000)
idx = np.nonzero(isbl)[0]
a, b = h1[idx], h2[idx]
S = (a >> 10) & 1
J1, J2 = (b >> 13) & 1, (b >> 11) & 1
I1, I2 = 1 - (J1 ^ S), 1 - (J2 ^ S)
off = (S << 24) | (I1 << 23) | (I2 << 22) | ((a & 0x3FF) << 12) | ((b & 0x7FF) << 1)
off = np.where(S == 1, off - (1 << 25), off)
pc = B + idx * 2
tgt = pc + 4 + off
md = cs.Cs(cs.CS_ARCH_ARM, cs.CS_MODE_THUMB)
md.detail = True
for site, t in zip(pc[np.isin(tgt, [0x901b3b7a, 0x901b3b30])], tgt[np.isin(tgt, [0x901b3b7a, 0x901b3b30])]):
    site = int(site)
    # try several start offsets back, keep the decode that lands exactly on the BL
    best = None
    for back in range(40, 2, -2):
        ins = list(md.disasm(raw[site - back - B:site - B], site - back))
        if ins and ins[-1].address + ins[-1].size == site:
            best = ins
            break
    if not best:
        continue
    r1 = r2 = None
    for i in best:
        ops = i.op_str
        if ops.startswith("r1,") and i.mnemonic.startswith("mov"):
            r1 = ops.split(",", 1)[1].strip()
        if ops.startswith("r2,"):
            note = ""
            if "[pc" in ops:
                la = ((i.address + 4) & ~3) + i.operands[1].mem.disp
                note = f" (={struct.unpack_from('<I', raw, la - B)[0]:#x})"
            r2 = f"{i.mnemonic} {ops}{note}"
    try:
        r1v = int(r1.lstrip("#"), 0) if r1 and r1.startswith("#") else None
    except ValueError:
        r1v = None
    if r1v == cls:
        print(f"{site:#x}  size: {r2}")
