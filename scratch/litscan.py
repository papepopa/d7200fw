#!/usr/bin/env python3
"""Scratch, read-only: every 4-aligned word in the B block equal to one of the given values.
Usage: python3 -I scratch/litscan.py <val> [<val> ...]"""
import sys
import numpy as np
B = 0x90020000
d = open("fw/dec/D7200_0104/2_b1230_104.bin", "rb").read()
w = np.frombuffer(d[:len(d) // 4 * 4], dtype="<u4")
for v in sys.argv[1:]:
    hits = np.nonzero(w == int(v, 0))[0] * 4 + B
    print(f"{v}: " + " ".join(hex(int(h)) for h in hits[:60]) + (f" ... ({len(hits)})" if len(hits) > 60 else ""))
