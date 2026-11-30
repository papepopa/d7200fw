#!/usr/bin/env python3
"""Scratch, read-only: find every Thumb-2 BL/B.W (T4) in the B block whose target is one of the given VAs.
Usage: python3 -I scratch/blscan.py <va> [<va> ...]   (B block, load address 0x90020000)"""
import sys
import numpy as np

B = 0x90020000
d = np.frombuffer(open("fw/dec/D7200_0104/2_b1230_104.bin", "rb").read(), dtype=np.uint8)
targets = {int(a, 0) for a in sys.argv[1:]}
n = (len(d) - 4) // 2
h1 = d[0:2 * n:2].astype(np.uint32) | (d[1:2 * n + 1:2].astype(np.uint32) << 8)
h2 = np.roll(h1, -1)
is_bl = ((h1 & 0xF800) == 0xF000) & (((h2 & 0xD000) == 0xD000) | ((h2 & 0xD000) == 0x9000))
idx = np.nonzero(is_bl)[0]
a, b = h1[idx], h2[idx]
S = (a >> 10) & 1
J1, J2 = (b >> 13) & 1, (b >> 11) & 1
I1, I2 = 1 - (J1 ^ S), 1 - (J2 ^ S)
imm = (S << 24) | (I1 << 23) | (I2 << 22) | ((a & 0x3FF) << 12) | ((b & 0x7FF) << 1)
imm = np.where(S == 1, imm.astype(np.int64) - (1 << 25), imm.astype(np.int64))
pc = idx.astype(np.int64) * 2 + B
tgt = pc + 4 + imm
for t in sorted(targets):
    hits = pc[tgt == t]
    kinds = ["bl" if (b[k] & 0xD000) == 0xD000 else "b.w" for k in np.nonzero(tgt == t)[0]]
    print(f"{t:#x}: " + (", ".join(f"{k} {int(h):#x}" for k, h in zip(kinds, hits)) or "none"))
