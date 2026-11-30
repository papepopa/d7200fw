#!/usr/bin/env python3
"""Scratch, read-only: compare the co64 garbage batch by batch (32 entries = 256 B each)."""
import struct, sys, collections
p, co_pos = sys.argv[1], int(sys.argv[2], 0)
with open(p, 'rb') as f:
    f.seek(co_pos + 12); n = struct.unpack('>I', f.read(4))[0]; raw = f.read(n * 8)
B = 256
batches = [raw[i:i+B] for i in range(0, len(raw), B)]
c = collections.Counter(batches)
print('batches', len(batches), 'distinct', len(c), 'most common count', c.most_common(1)[0][1])
data0 = co_pos + 16
for b in (0, 1, 2, 3, 78, 79, 80, 110, 111, 112):
    blk = batches[b]
    print(f'batch {b:3d} @file {data0 + b*B:#x}: ' + blk[:48].hex(' ', 4))
# compare batch b with b+1 byte-level equality fraction
eq = [sum(x == y for x, y in zip(batches[i], batches[i+1])) for i in range(len(batches) - 2)]
print('bytes equal between consecutive batches: min', min(eq), 'max', max(eq), 'mean', sum(eq)/len(eq))
# any all-zero regions?
print('zero batches', sum(1 for x in batches if x.count(0) == len(x)))
