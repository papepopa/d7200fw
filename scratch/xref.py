#!/usr/bin/env python3
"""Scratch: find ARM-mode PC-relative LDRs that load a given literal slot, and disassemble around them.

Usage: xref.py <B file> <base> <literal_addr> [before] [after]
  Disassembles from (load_site - before) to (load_site + after) for every LDR that reads literal_addr.
"""
import struct
import sys

from capstone import CS_ARCH_ARM, CS_MODE_ARM, Cs

path, base, lit = sys.argv[1], int(sys.argv[2], 0), int(sys.argv[3], 0)
before = int(sys.argv[4], 0) if len(sys.argv) > 4 else 0x80
after = int(sys.argv[5], 0) if len(sys.argv) > 5 else 0x100
B = open(path, "rb").read()
md = Cs(CS_ARCH_ARM, CS_MODE_ARM)

sites = []
lit_off = lit - base
for off in range(max(0, lit_off - 4096 - 8), lit_off, 4):
    w = struct.unpack_from("<I", B, off)[0]
    # LDR (immediate, literal): cond 010 P U 0 W 1 1111 Rt imm12, with P=1 W=0
    if (w & 0x0F7F0000) == 0x051F0000:
        imm = w & 0xFFF
        up = (w >> 23) & 1
        pc = base + off + 8
        tgt = pc + imm if up else pc - imm
        if tgt == lit:
            sites.append(base + off)

print(f"literal {lit:#x} loaded at: {[hex(s) for s in sites]}")
for s in sites:
    start = s - before
    code = B[start - base:s - base + after]
    print(f"\n--- around {s:#x}")
    for ins in md.disasm(code, start):
        extra = ""
        if ins.mnemonic.startswith("ldr") and "[pc, #" in ins.op_str:
            imm = int(ins.op_str.split("#")[1].rstrip("]"), 0)
            la = ins.address + 8 + imm
            if 0 <= la - base < len(B) - 4:
                extra = f"   ; ={struct.unpack_from('<I', B, la - base)[0]:#x}"
        mark = "  <==" if ins.address == s else ""
        print(f"  {ins.address:#x}: {ins.mnemonic:8} {ins.op_str}{extra}{mark}")
