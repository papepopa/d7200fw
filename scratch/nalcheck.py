#!/usr/bin/env python3
"""Scratch, read-only: rebuild chunk offsets from stsz+stsc (contiguous from 0x20), then check
that sampled frames are exact AVCC NAL-length chains; also check stss frames start an IDR."""
import struct, sys
p, stsz_pos, stss_pos, step = sys.argv[1], int(sys.argv[2], 0), int(sys.argv[3], 0), int(sys.argv[4])
with open(p, 'rb') as f:
    f.seek(stsz_pos + 12); ss, cnt = struct.unpack('>II', f.read(8)); sizes = struct.unpack(f'>{cnt}I', f.read(cnt * 4))
    f.seek(stss_pos + 12); ns = struct.unpack('>I', f.read(4))[0]; stss = set(struct.unpack(f'>{ns}I', f.read(ns * 4)))
    offs = []; pos = 0x20
    for s in sizes: offs.append(pos); pos += s
    pick = set(range(0, cnt, step)) | {cnt - 1}
    for k in (1, 2, 3):  # frames around each 4 GiB boundary
        j = next(i for i, o in enumerate(offs) if o >= k << 32); pick |= {j - 1, j, j + 1}
    ok = bad = idr_ok = idr_bad = 0
    for i in sorted(pick):
        f.seek(offs[i]); buf = f.read(sizes[i]); q = 0; types = []
        while q + 4 <= len(buf):
            L = struct.unpack_from('>I', buf, q)[0]
            if L == 0 or q + 4 + L > len(buf): break
            types.append(buf[q + 4] & 0x1f); q += 4 + L
        good = q == len(buf) and types
        ok += bool(good); bad += not good
        if not good and bad <= 5: print('BAD frame', i, hex(offs[i]), sizes[i], q, types[:6])
        if (i + 1) in stss:
            if 5 in types: idr_ok += 1
            else: idr_bad += 1
    print(f'frames checked {ok + bad}: exact NAL chains {ok}, bad {bad}; stss frames with IDR {idr_ok}, without {idr_bad}')
    print('end of data', hex(pos), 'NAL types seen in last frame', types)
