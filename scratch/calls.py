#!/usr/bin/env python3
"""Scratch: find Thumb-2 BL/BLX calls to given targets, and MOVW/MOVT pairs forming addresses in a range.

Usage: calls.py <B file> <base> <lo> <hi> <target>...
  lo/hi: address range for MOVW/MOVT search
"""
import struct
import sys

path, base, lo, hi = sys.argv[1], int(sys.argv[2], 0), int(sys.argv[3], 0), int(sys.argv[4], 0)
targets = {int(t, 0) for t in sys.argv[5:]}
B = open(path, "rb").read()
n = len(B) // 2
H = struct.unpack_from(f"<{n}H", B, 0)

calls = {t: [] for t in targets}
movw = {}  # (offset) -> (rd, imm16)
movt = []
for i in range(n - 1):
    h1 = H[i]
    if (h1 & 0xF800) == 0xF000:
        h2 = H[i + 1]
        if (h2 & 0xC000) == 0xC000:
            s = (h1 >> 10) & 1
            j1 = (h2 >> 13) & 1
            j2 = (h2 >> 11) & 1
            i1 = 1 - (j1 ^ s)
            i2 = 1 - (j2 ^ s)
            imm = (s << 24) | (i1 << 23) | (i2 << 22) | ((h1 & 0x3FF) << 12) | ((h2 & 0x7FF) << 1)
            if s:
                imm -= 1 << 25
            a = base + 2 * i
            if h2 & 0x1000:  # BL
                tgt = a + 4 + imm
            else:  # BLX -> ARM
                tgt = ((a + 4) & ~3) + imm
            if tgt in calls:
                calls[tgt].append(a)
    # MOVW: 11110 i 10 0 1 0 0 imm4 | 0 imm3 Rd imm8 ; MOVT: 11110 i 10 1 1 0 0 imm4 | ...
    if (h1 & 0xFBF0) in (0xF240, 0xF2C0):
        h2 = H[i + 1]
        if h2 & 0x8000 == 0:
            imm16 = ((h1 & 0xF) << 12) | (((h1 >> 10) & 1) << 11) | (((h2 >> 12) & 7) << 8) | (h2 & 0xFF)
            rd = (h2 >> 8) & 0xF
            if (h1 & 0xFBF0) == 0xF240:
                movw[2 * i] = (rd, imm16)
            elif imm16 == (lo >> 16) or imm16 == (hi >> 16):
                movt.append((2 * i, rd, imm16))

for t, sites in calls.items():
    print(f"calls to {t:#x}: {len(sites)}  " + " ".join(hex(s) for s in sites[:40]))
print(f"MOVT with upper half {lo >> 16:#x}/{hi >> 16:#x}: {len(movt)}")
for off, rd, top in movt:
    # look back up to 16 halfwords for a MOVW to the same register
    for back in range(2, 34, 2):
        if off - back in movw and movw[off - back][0] == rd:
            addr = (top << 16) | movw[off - back][1]
            if lo <= addr < hi:
                print(f"  MOVW/MOVT r{rd} = {addr:#x} at {base + off - back:#x}")
            break
