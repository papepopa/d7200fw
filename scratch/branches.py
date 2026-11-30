#!/usr/bin/env python3
"""Scratch: find every Thumb-2 BL / BLX / B.W (T4) / B<cond>.W (T3) and every data word
(plain or Thumb |1) that targets the given addresses. Independent of Ghidra.

Usage: branches.py <B file> <base> <target>...
"""
import struct
import sys

path, base = sys.argv[1], int(sys.argv[2], 0)
targets = [int(t, 0) for t in sys.argv[3:]]
B = open(path, "rb").read()
n = len(B) // 2
H = struct.unpack_from(f"<{n}H", B, 0)
hits = {t: [] for t in targets}


def sx(v, bits):
    return v - (1 << bits) if v & (1 << (bits - 1)) else v


for k in range(n - 1):
    h1 = H[k]
    if (h1 & 0xF800) != 0xF000:
        continue
    h2 = H[k + 1]
    a = base + 2 * k
    s = (h1 >> 10) & 1
    j1 = (h2 >> 13) & 1
    j2 = (h2 >> 11) & 1
    top = h2 & 0xD000
    if top in (0xD000, 0xC000, 0x9000):  # BL (T1), BLX (T2), B.W (T4)
        i1, i2 = 1 - (j1 ^ s), 1 - (j2 ^ s)
        imm = sx((s << 24) | (i1 << 23) | (i2 << 22) | ((h1 & 0x3FF) << 12) | ((h2 & 0x7FF) << 1), 25)
        if top == 0xC000:
            kind, tgt = "BLX", ((a + 4) & ~3) + imm
        else:
            kind, tgt = ("BL" if top == 0xD000 else "B.W"), a + 4 + imm
    elif top == 0x8000 and ((h1 >> 6) & 0xF) < 0xE:  # B<cond>.W (T3)
        imm = sx((s << 20) | (j2 << 19) | (j1 << 18) | ((h1 & 0x3F) << 12) | ((h2 & 0x7FF) << 1), 21)
        kind, tgt = "Bcc.W", a + 4 + imm
    else:
        continue
    if tgt in hits:
        hits[tgt].append((a, kind))

W = struct.unpack_from(f"<{len(B) // 4}I", B, 0)
for t in targets:
    ptrs = [base + 4 * j for j, w in enumerate(W) if w in (t, t | 1)]
    print(f"== {t:#x}")
    print(f"   branches ({len(hits[t])}): " + ", ".join(f"{a:#x} {kd}" for a, kd in hits[t]))
    print(f"   data pointers t or t|1 ({len(ptrs)}): " + ", ".join(hex(p) for p in ptrs))
