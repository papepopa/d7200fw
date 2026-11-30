#!/usr/bin/env python3
"""Scratch, read-only: find instructions that load a literal == <base> and, within <window> bytes after,
an access with displacement <disp> (any ldr/str variant). Thumb, B block.
Usage: python3 -I scratch/fieldscan.py <base> <disp> [window]"""
import struct
import sys
from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
B = 0x90020000
d = open("fw/dec/D7200_0104/2_b1230_104.bin", "rb").read()
base, disp = int(sys.argv[1], 0), int(sys.argv[2], 0)
win = int(sys.argv[3], 0) if len(sys.argv) > 3 else 0x80
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
md.detail = True
pools = [o for o in range(0, len(d) - 3, 4) if struct.unpack_from("<I", d, o)[0] == base]
seen = set()
for p in pools:
    # 16-bit ldr rX,[pc,#imm] within 1020 B before the pool, and 32-bit ldr.w within 4095
    for a in range(max(0, p - 4096), p, 2):
        h = struct.unpack_from("<H", d, a)[0]
        lit = None
        if (h & 0xF800) == 0x4800 and ((a + 4) & ~3) + (h & 0xFF) * 4 == p:
            lit = a
        elif h == 0xF8DF and ((a + 4) & ~3) + (struct.unpack_from("<H", d, a + 2)[0] & 0xFFF) == p:
            lit = a
        if lit is None or lit in seen:
            continue
        seen.add(lit)
        for i in md.disasm(d[lit:lit + win], B + lit):
            if i.mnemonic.startswith(("ldr", "str")) and f"#{disp:#x}]" in i.op_str:
                print(f"lit@{B + lit:#x}  {i.address:#x} {i.mnemonic} {i.op_str}")
