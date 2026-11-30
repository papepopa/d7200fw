#!/usr/bin/env python3
"""Scratch: find Thumb/Thumb-2 PC-relative LDRs that read a given literal slot; disassemble around them.

Usage: txref.py <B file> <base> <literal_addr> [before] [after]
"""
import struct
import sys

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs

path, base, lit = sys.argv[1], int(sys.argv[2], 0), int(sys.argv[3], 0)
before = int(sys.argv[4], 0) if len(sys.argv) > 4 else 0x60
after = int(sys.argv[5], 0) if len(sys.argv) > 5 else 0x60
B = open(path, "rb").read()
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)


def hw(off):
    return struct.unpack_from("<H", B, off)[0]


sites = []
lit_off = lit - base
for off in range(max(0, lit_off - 4100) & ~1, lit_off, 2):
    a = base + off
    pc = (a + 4) & ~3
    h1 = hw(off)
    if (h1 & 0xF800) == 0x4800 and pc + (h1 & 0xFF) * 4 == lit:  # LDR Rt, [pc, #imm8*4]
        sites.append(a)
    if h1 in (0xF8DF, 0xF85F):  # LDR.W Rt, [pc, #+/-imm12]
        imm = hw(off + 2) & 0xFFF
        if (pc + imm if h1 == 0xF8DF else pc - imm) == lit:
            sites.append(a)

print(f"literal {lit:#x} loaded at: {[hex(s) for s in sites]}")
for s in sites:
    start = s - before
    print(f"\n--- around {s:#x}")
    for ins in md.disasm(B[start - base:s - base + after], start):
        extra = ""
        if ins.mnemonic.startswith("ldr") and "[pc, #" in ins.op_str:
            imm = int(ins.op_str.split("#")[1].rstrip("]"), 0)
            la = ((ins.address + 4) & ~3) + imm
            if 0 <= la - base < len(B) - 4:
                extra = f"   ; ={struct.unpack_from('<I', B, la - base)[0]:#x}"
        mark = "  <==" if ins.address == s else ""
        print(f"  {ins.address:#x}: {ins.mnemonic:8} {ins.op_str}{extra}{mark}")
