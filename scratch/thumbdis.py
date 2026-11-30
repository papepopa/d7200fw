#!/usr/bin/env python3
"""Scratch, read-only: Thumb disassembly of B-firmware VA ranges with literal-pool values.

Usage: python3 -I tmp/dis.py <va_start> <va_end> [<va_start> <va_end> ...]
B block = fw/dec/D7200_0104/2_b1230_104.bin, load address 0x90020000.
"""
import struct
import sys

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs

BIN = "fw/dec/D7200_0104/2_b1230_104.bin"
BASE = 0x90020000
data = open(BIN, "rb").read()
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
md.detail = True

args = [int(a, 0) for a in sys.argv[1:]]
for s, e in zip(args[::2], args[1::2]):
    print(f"--- {s:#x}..{e:#x}")
    off = s - BASE
    for i in md.disasm(data[off:e - BASE], s):
        extra = ""
        if i.mnemonic.startswith("ldr") and "[pc" in i.op_str:
            # literal: Align(PC,4) + imm
            try:
                imm = i.operands[1].mem.disp
                lit = ((i.address + 4) & ~3) + imm
                val = struct.unpack_from("<I", data, lit - BASE)[0]
                extra = f"   ; [{lit:#x}] = {val:#010x}"
            except Exception:
                pass
        print(f"  {i.address:08x}  {i.bytes.hex():<10} {i.mnemonic:<8} {i.op_str}{extra}")
