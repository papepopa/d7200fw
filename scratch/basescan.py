#!/usr/bin/env python3
"""Scratch, read-only: for every pc-relative literal load of one of the given base values anywhere in B,
print the following N instructions that store to / take the address of [reg, #lo..hi].
Usage: python3 -I scratch/basescan.py <lo> <hi> <base> [<base> ...]"""
import struct
import sys
import re
import capstone as cs
B = 0x90020000
d = open("fw/dec/D7200_0104/2_b1230_104.bin", "rb").read()
lo, hi = int(sys.argv[1], 0), int(sys.argv[2], 0)
bases = {int(x, 0) for x in sys.argv[3:]}
md = cs.Cs(cs.CS_ARCH_ARM, cs.CS_MODE_THUMB)
md.detail = True
# literal word positions
lits = {}
for o in range(0, len(d) - 3, 4):
    v = struct.unpack_from("<I", d, o)[0]
    if v in bases:
        lits[B + o] = v
for la, v in sorted(lits.items()):
    # candidate ldr sites: up to 4 KiB before
    for site in range(max(B, la - 4092), la, 2):
        o = site - B
        ins = next(md.disasm(d[o:o + 4], site), None)
        if not ins or not ins.mnemonic.startswith("ldr") or "[pc" not in ins.op_str:
            continue
        if ((site + 4) & ~3) + ins.operands[1].mem.disp != la:
            continue
        reg = ins.op_str.split(",")[0]
        out = []
        n = 0
        for j in md.disasm(d[o + ins.size:o + 160], site + ins.size):
            n += 1
            if n > 40:
                break
            m = re.search(r"\[" + reg + r", #(0x[0-9a-f]+|\d+)\]", j.op_str)
            if m and j.mnemonic.startswith("st"):
                off = int(m.group(1), 0) + (v - min(bases))
                if lo <= off <= hi:
                    out.append(f"{j.address:08x} {j.mnemonic} {j.op_str}")
            if re.match(r"(add|adds|add\.w|addw)$", j.mnemonic) and j.op_str.startswith(reg) is False and (", " + reg + ", #") in j.op_str:
                out.append(f"{j.address:08x} {j.mnemonic} {j.op_str}  (addr calc)")
            if j.op_str.split(",")[0] == reg and not j.mnemonic.startswith(("st", "cmp", "tst")):
                if not (j.mnemonic.startswith("add") and (reg + ", " + reg) in j.op_str):
                    break
        if out:
            print(f"lit {la:#x}={v:#x} ld@{site:#x} {reg}: " + " | ".join(out))
