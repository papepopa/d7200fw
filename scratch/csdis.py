#!/usr/bin/env python3
"""Scratch, read-only: Thumb disassembly of the B block with capstone; annotates pc-relative literal loads.
Usage: python3 -I scratch/csdis.py <start> <nbytes>"""
import struct
import sys
import capstone as cs
B = 0x90020000
d = open("fw/dec/D7200_0104/2_b1230_104.bin", "rb").read()
a, n = int(sys.argv[1], 0), int(sys.argv[2], 0)
md = cs.Cs(cs.CS_ARCH_ARM, cs.CS_MODE_THUMB)
md.detail = True
for ins in md.disasm(d[a - B:a - B + n], a):
    note = ""
    if ins.mnemonic.startswith("ldr") and "[pc" in ins.op_str:
        try:
            off = ins.operands[1].mem.disp
            la = ((ins.address + 4) & ~3) + off
            note = f"   ; [{la:#x}] = {struct.unpack_from('<I', d, la - B)[0]:#x}"
        except Exception:
            pass
    print(f"{ins.address:08x}  {ins.mnemonic:8s} {ins.op_str}{note}")
