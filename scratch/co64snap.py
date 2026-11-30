#!/usr/bin/env python3
"""Scratch, read-only: map each co64 batch to its snapshot id, and locate real entries inside snapshots."""
import struct, sys
p, co_pos, stsz_pos = sys.argv[1], int(sys.argv[2], 0), int(sys.argv[3], 0)
with open(p, 'rb') as f:
    f.seek(co_pos + 12); n = struct.unpack('>I', f.read(4))[0]; raw = f.read(n * 8)
    f.seek(stsz_pos + 12); ss, cnt = struct.unpack('>II', f.read(8)); sizes = struct.unpack(f'>{cnt}I', f.read(cnt * 4))
spc = [30] * (n - 1) + [15]
exp = []; pos = 0x20; s = 0
for c in range(n):
    exp.append(pos)
    for k in range(spc[c]): pos += sizes[s]; s += 1
idx = {v: i for i, v in enumerate(exp)}
B = 256; batches = [raw[i:i+B] for i in range(0, len(raw), B)]
ids = {}; seq = []
for b in batches:
    if b not in ids: ids[b] = len(ids)
    seq.append(ids[b])
runs = []; st = 0
for i in range(1, len(seq) + 1):
    if i == len(seq) or seq[i] != seq[st]: runs.append((st, i - 1, seq[st])); st = i
print('batch runs (first,last,snapshot):', runs)
for b, sid in sorted(ids.items(), key=lambda x: x[1]):
    ents = struct.unpack('>64I', b) if len(b) == 256 else struct.unpack(f'>{len(b)//4}I', b)
    hits = []
    for j in range(len(ents) // 2):
        v = ents[2*j] << 32 | ents[2*j+1]
        if v in idx: hits.append((j, idx[v]))
    print(f'snapshot {sid}: slots matching real entries (slot, entry#): {hits}')
