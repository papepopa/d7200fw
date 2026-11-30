#!/usr/bin/env python3
"""Scratch: dump a region of a decoded block as LE u32 words (+ u16 halves), annotated.

Usage: dump.py <file> <start> <end> [words_per_line]
"""
import struct
import sys

path, start, end = sys.argv[1], int(sys.argv[2], 0), int(sys.argv[3], 0)
per = int(sys.argv[4]) if len(sys.argv) > 4 else 4
data = open(path, "rb").read()


def ann(v):
    if v and v % 1_000_000 == 0 and v <= 200_000_000:
        return f"{v // 1_000_000}M"
    if v and v % 1000 == 0 and v <= 200_000:
        return f"{v // 1000}k"
    if 0x90000000 <= v < 0xA0000000 or 0x10000000 <= v < 0x11000000:
        return "ptr"
    return ""


start &= ~3
for o in range(start, end, 4 * per):
    words = struct.unpack_from(f"<{per}I", data, o)
    cells = [f"{w:08x}{'(' + ann(w) + ')' if ann(w) else '':<7}" for w in words]
    print(f"{o:#09x}: " + " ".join(f"{c:<16}" for c in cells))
