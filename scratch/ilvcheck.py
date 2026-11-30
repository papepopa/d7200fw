#!/usr/bin/env python3
"""Scratch, read-only: check interleaved video+audio co64 entries of a MOV against offsets rebuilt from
video stsz/stsc and audio stsc (constant 4 B per PCM sample frame).
Usage: python3 -I scratch/ilvcheck.py <mov> <v_stsz> <v_stsc> <v_co64> <a_stsc> <a_co64> <mdat_end>"""
import struct
import sys
import numpy as np
p = sys.argv[1]
vsz, vsc, vco, asc, aco, mend = (int(x, 0) for x in sys.argv[2:])
f = open(p, "rb")
def atom(pos):
    f.seek(pos)
    n = struct.unpack(">I", f.read(4))[0]
    f.seek(pos)
    return f.read(n)
def stsc(b):
    n = struct.unpack_from(">I", b, 12)[0]
    return [struct.unpack_from(">III", b, 16 + 12 * i) for i in range(n)]
def per_chunk(tab, nchunks):
    out = np.zeros(nchunks, dtype=np.int64)
    for i, (first, spc, _) in enumerate(tab):
        last = tab[i + 1][0] - 1 if i + 1 < len(tab) else nchunks
        out[first - 1:last] = spc
    return out
b = atom(vsz); cnt = struct.unpack_from(">I", b, 16)[0]
sizes = np.frombuffer(b, dtype=">u4", count=cnt, offset=20).astype(np.int64)
b = atom(vco); n = struct.unpack_from(">I", b, 12)[0]
vo = np.frombuffer(b, dtype=">u8", count=n, offset=16).astype(np.int64)
b = atom(aco); na = struct.unpack_from(">I", b, 12)[0]
ao = np.frombuffer(b, dtype=">u8", count=na, offset=16).astype(np.int64)
vpc = per_chunk(stsc(atom(vsc)), n)
apc = per_chunk(stsc(atom(asc)), na)
assert vpc.sum() == cnt, (vpc.sum(), cnt)
vbytes = np.add.reduceat(sizes, np.concatenate(([0], np.cumsum(vpc)[:-1])))
abytes = apc * 4
pos = 0x20
bad = 0
for i in range(max(n, na)):
    if i < n:
        if vo[i] != pos:
            bad += 1
            if bad <= 5: print(f"video chunk {i}: co64 {vo[i]:#x} expected {pos:#x}")
        pos += int(vbytes[i])
    if i < na:
        if ao[i] != pos:
            bad += 1
            if bad <= 5: print(f"audio chunk {i}: co64 {ao[i]:#x} expected {pos:#x}")
        pos += int(abytes[i])
print(f"video chunks {n}, audio chunks {na}, frames {cnt}, audio samples {int(apc.sum())}")
print(f"mismatches {bad}; rebuilt end {pos:#x} vs mdat end {mend:#x} -> {'OK' if pos == mend else 'DIFF'}")
print(f"entries above 4 GiB: video {(vo >= 2**32).sum()}, audio {(ao >= 2**32).sum()}")
