#!/usr/bin/env python3
"""Scratch, read-only: dump co64 table + stsz of a MOV, compare offsets to expected cumulative layout."""
import struct, sys
p, co_pos, stsz_pos, stsc_pos = sys.argv[1], int(sys.argv[2], 0), int(sys.argv[3], 0), int(sys.argv[4], 0)
with open(p, 'rb') as f:
    f.seek(co_pos + 12); n = struct.unpack('>I', f.read(4))[0]
    raw = f.read(n * 8)
    f.seek(stsz_pos + 12); ss, cnt = struct.unpack('>II', f.read(8))
    sizes = struct.unpack(f'>{cnt}I', f.read(cnt * 4))
    f.seek(stsc_pos + 12); ns = struct.unpack('>I', f.read(4))[0]
    stsc = [struct.unpack('>III', f.read(12)) for _ in range(ns)]
print('co64 n', n, 'stsz count', cnt, 'stsc', stsc)
# samples per chunk
spc = []
for i, (first, per, _) in enumerate(stsc):
    last = stsc[i + 1][0] if i + 1 < len(stsc) else n + 1
    spc += [per] * (last - first)
# expected offsets assuming contiguous video-only data from 0x20
exp = []; pos = 0x20; s = 0
for c in range(n):
    exp.append(pos)
    for k in range(spc[c]): pos += sizes[s]; s += 1
print('samples consumed', s, 'expected end', hex(pos))
hi = [struct.unpack('>II', raw[8*i:8*i+8]) for i in range(n)]
bad = [i for i in range(n) if (hi[i][0] << 32 | hi[i][1]) != exp[i]]
print('mismatching entries:', len(bad))
for i in list(range(0, 6)) + bad[:20] + list(range(n - 3, n)):
    h, l = hi[i]
    print(f'{i:5d}: raw={raw[8*i:8*i+8].hex()} hi={h:#010x} lo={l:#010x} exp={exp[i]:#x} {"OK" if (h<<32|l)==exp[i] else "BAD"}')
# classify: low word right, high word wrong?
lo_ok = sum(1 for i in bad if hi[i][1] == exp[i] & 0xffffffff)
print('bad entries with correct low word:', lo_ok)
# where does it start/stop going bad
if bad:
    print('first bad', bad[0], 'last bad', bad[-1], 'exp at first bad', hex(exp[bad[0]]))
    runs = []; st = bad[0]; pr = bad[0]
    for b in bad[1:]:
        if b != pr + 1: runs.append((st, pr)); st = b
        pr = b
    runs.append((st, pr)); print('bad runs (first 20):', runs[:20], 'total runs', len(runs))
