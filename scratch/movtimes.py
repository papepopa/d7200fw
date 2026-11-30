#!/usr/bin/env python3
"""Scratch, read-only: print mvhd/tkhd/mdhd creation+modification times (QuickTime 1904 epoch, shown raw as
UTC-naive wall clock) and duration of a MOV, plus any ASCII date strings in udta/NCDT."""
import datetime as dt
import re
import struct
import sys
p = sys.argv[1]
f = open(p, "rb")
E = dt.datetime(1904, 1, 1)
def hdr(pos):
    f.seek(pos)
    n, t = struct.unpack(">I4s", f.read(8))
    h = 8
    if n == 1:
        n = struct.unpack(">Q", f.read(8))[0]
        h = 16
    return n, t, h
pos = 0
size = f.seek(0, 2)
while pos < size:
    n, t, h = hdr(pos)
    if t == b"moov":
        f.seek(pos)
        moov = f.read(n)
        break
    pos += n
for tag in (b"mvhd", b"tkhd", b"mdhd"):
    for m in re.finditer(re.escape(tag), moov):
        o = m.end()
        c, mo = struct.unpack_from(">II", moov, o + 4)
        print(tag.decode(), "created", E + dt.timedelta(seconds=c), "modified", E + dt.timedelta(seconds=mo))
for s in sorted(set(re.findall(rb"\d{4}:\d\d:\d\d \d\d:\d\d:\d\d", moov))):
    print("date string:", s.decode())
