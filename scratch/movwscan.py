#!/usr/bin/env python3
"""Scratch, read-only: find Thumb-2 MOVW Rd,#imm16 (and 4-aligned literal words) with the given values in the B block.
Usage: python3 -I scratch/movwscan.py <imm16> [<imm16> ...]"""
import struct
import sys
B = 0x90020000
d = open("fw/dec/D7200_0104/2_b1230_104.bin", "rb").read()
want = {int(v, 0): [] for v in sys.argv[1:]}
for o in range(0, len(d) - 3, 2):
    h1, h2 = struct.unpack_from("<HH", d, o)
    if (h1 & 0xFBF0) == 0xF240 and not (h2 & 0x8000):
        imm = ((h1 & 0xF) << 12) | (((h1 >> 10) & 1) << 11) | (((h2 >> 12) & 7) << 8) | (h2 & 0xFF)
        if imm in want:
            want[imm].append(f"{B + o:#x}/r{(h2 >> 8) & 0xF}")
for v, hits in want.items():
    lit = [hex(B + o) for o in range(0, len(d) - 3, 4) if struct.unpack_from("<I", d, o)[0] == v]
    print(f"{v:#x}: movw {len(hits)}: {' '.join(hits[:40])}")
    print(f"        lit  {len(lit)}: {' '.join(lit[:20])}")
