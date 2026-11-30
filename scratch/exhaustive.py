#!/usr/bin/env python3
"""Scratch: exhaustive byte-level checks on a decoded B firmware, independent of Ghidra.

A) every word (any alignment) whose value points into the video record table
B) every occurrence of each (max,avg) bitrate pair used by the table, inside and outside it
C) every occurrence of the WxH words, to find any second table with the same shape

Usage: exhaustive.py <B file> <base> <table addr> <records>
"""
import struct
import sys
from collections import Counter

path, base, tbl, nrec = sys.argv[1], int(sys.argv[2], 0), int(sys.argv[3], 0), int(sys.argv[4], 0)
B = open(path, "rb").read()
REC = 28
tbl_off = tbl - base
lo, hi = tbl, tbl + nrec * REC
print(f"file {path}  B = {base:#x}..{base + len(B):#x}")
print(f"table {lo:#x}..{hi:#x} (B+{tbl_off:#x}, {nrec} x {REC} bytes)\n")

# ---- A: pointers into the table, at every byte alignment
print("== A) words pointing into the table (every byte alignment)")
hits = []
for off in range(len(B) - 3):
    v = int.from_bytes(B[off:off + 4], "little")
    if lo <= v < hi:
        hits.append((off, v))
aligned = [(o, v) for o, v in hits if o % 4 == 0]
print(f"   total {len(hits)}, 4-aligned {len(aligned)}, unaligned {len(hits) - len(aligned)}")
for o, v in hits:
    rec, fld = divmod(v - lo, REC)
    print(f"   B+{o:#09x} (addr {base + o:#x}{'' if o % 4 == 0 else ', UNALIGNED'}) -> {v:#x} = record {rec} field +{fld:#x}")

# ---- B: bitrate pairs
print("\n== B) (max,avg) pairs used by the table, everywhere in B")
pairs = Counter()
for r in range(nrec):
    mx, av = struct.unpack_from("<2I", B, tbl_off + r * REC + 0x10)
    pairs[(mx, av)] += 1
for (mx, av), cnt in sorted(pairs.items(), key=lambda kv: -kv[0][0]):
    needle = struct.pack("<2I", mx, av)
    offs = []
    i = -1
    while (i := B.find(needle, i + 1)) != -1:
        offs.append(i)
    inside = [o for o in offs if tbl_off <= o < tbl_off + nrec * REC]
    outside = [o for o in offs if o not in inside]
    print(f"   {mx // 1000000:3}/{av // 1000000:<3} Mbps  used {cnt}x in table | found {len(offs)} total, "
          f"{len(inside)} inside, {len(outside)} outside")
    for o in outside:
        print(f"        outside: B+{o:#09x} (addr {base + o:#x}){'' if o % 4 == 0 else ' UNALIGNED'}")

# ---- C: WxH words, to spot a second table of the same shape
print("\n== C) WxH words (u16 h, u16 w) anywhere in B")
for label, val in (("1920x1080", (1080 << 16) | 1920), ("1280x720", (720 << 16) | 1280), ("640x424", (424 << 16) | 640)):
    needle = struct.pack("<I", val)
    offs = []
    i = -1
    while (i := B.find(needle, i + 1)) != -1:
        offs.append(i)
    inside = [o for o in offs if tbl_off <= o < tbl_off + nrec * REC]
    out = [o for o in offs if o not in inside]
    print(f"   {label:10} {val:#010x}: {len(offs)} total, {len(inside)} inside table, {len(out)} outside")
    # cluster the outside hits: a second table would show a constant stride
    if out:
        strides = Counter(b - a for a, b in zip(out, out[1:]))
        print(f"        outside offsets: {' '.join(f'{o:#x}' for o in out[:20])}{' ...' if len(out) > 20 else ''}")
        print(f"        most common gaps: {strides.most_common(4)}")
