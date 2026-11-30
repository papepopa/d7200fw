#!/usr/bin/env python3
"""Scratch, read-only: run FUN_900fe97a of a package in unicorn, print the writer index layout
(region per pointer, capacity in entries) and check it; struct size read from the package (0x900fecb0). Usage: python3 -I tests/layouttest.py pkg [vframes achunks]"""
import struct, sys
sys.path.insert(0, "tools"); import nkfw  # noqa: E402
sys.path.insert(0, "tests")
from ucshim import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_SP, UC_ARM_REG_LR  # noqa: E402
B, SENT, WR = 0x90020000, 0x30000000, 0x21000000
pkg = nkfw.Package(open(sys.argv[1], "rb").read()); img = pkg.block(pkg.by_name("b1230_104.bin"))
SIZE = struct.unpack_from("<I", img, 0x900fecb0 - B)[0]; print(f"  struct size {SIZE:#x}")
VF, AC = (int(sys.argv[2]), int(sys.argv[3])) if len(sys.argv) > 3 else (None, None)
img = bytearray(img); MEMSET = 0x9016f98e                # memset(dst, val, n): stubbed to bx lr + done in Python
img[MEMSET - B:MEMSET - B + 2] = bytes.fromhex("7047")
uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)


def on_code(u, addr, size, _):
    if addr == MEMSET:
        d, v, n = (u.reg_read(x) for x in (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2))
        u.mem_write(d, bytes([v & 0xff]) * n)


uc.mem_map(B, (len(img) + 0xfff) & ~0xfff); uc.mem_write(B, bytes(img))
uc.mem_map(0x20000000, 0x2000000); uc.mem_map(SENT, 0x1000)
uc.mem_write(WR, b"\xa5" * SIZE)                      # poison: the memset must clear it all
uc.reg_write(UC_ARM_REG_R0, 0x20f00000); uc.reg_write(UC_ARM_REG_R1, WR); uc.reg_write(UC_ARM_REG_R2, 0x1234)
uc.reg_write(UC_ARM_REG_SP, 0x20ff0000); uc.reg_write(UC_ARM_REG_LR, SENT | 1)
uc.hook_add(UC_HOOK_CODE, on_code)
uc.emu_start(0x900fe97a | 1, SENT, count=200_000_000)
r32 = lambda a: struct.unpack("<I", uc.mem_read(a, 4))[0]
ok = uc.reg_read(UC_ARM_REG_R0) == 0 and r32(0x20f00000) == WR and r32(WR) == 0x1234
names = {0x118: "hdr a", 0x164: "hdr b", 0x19c: "hdr c", 0x454: "hdr d", 0x1cc: "v stts", 0x1e0: "v stsc", 0x1f8: "v stsz",
         0x20c: "v stco", 0x220: "v ctts", 0x234: "v stss", 0x1b8: "v stsd", 0x410: "misc 410", 0x418: "misc 418",
         0x2e4: "misc 2e4", 0x318: "misc 318", -1: "misc [318]+c", 0x348: "a stts", 0x35c: "a stsc", 0x388: "a stco",
         0x374: "a stsz", 0x334: "a stsd"}
ptr = {k: (r32(WR + k) if k >= 0 else r32(r32(WR + 0x318) + 0xc)) - WR for k in names}
order = sorted(ptr.items(), key=lambda kv: kv[1]); size = {}
for i, (k, o) in enumerate(order):
    size[k] = (order[i + 1][1] if i + 1 < len(order) else SIZE) - o
esz = {0x1cc: 8, 0x1e0: 12, 0x1f8: 4, 0x20c: 4, 0x220: 8, 0x234: 4, 0x348: 8, 0x35c: 12, 0x388: 4, 0x374: 4}
for k, o in order:
    print(f"  +{o:#08x}  {size[k]:8d} B  {names[k]:13s}" + (f"  {size[k] // esz[k]:7d} entries" if k in esz else ""))
ok &= len(set(ptr.values())) == len(ptr) and all(0 <= o < SIZE for o in ptr.values())
ok &= all(bytes(uc.mem_read(WR + ptr[k], size[k])).count(0) == size[k] for k in esz)   # index arrays zeroed
print('  checks: ret', uc.reg_read(UC_ARM_REG_R0), 'out', hex(r32(0x20f00000)), 'arg', hex(r32(WR)))
if VF:
    need = {0x1f8: VF, 0x220: VF, 0x20c: VF // 6, 0x234: VF // 6, 0x35c: AC, 0x388: AC, 0x1cc: 512, 0x348: 512, 0x374: 512}
    short = {names[k]: (size[k] // esz[k], n) for k, n in need.items() if size[k] // esz[k] < n}
    ok &= not short and size[0x1b8] == 10000 and size[0x334] >= 0x1000 and size[0x1e0] == 0x24
    print("  short:", short or "none")
print("LAYOUT", "PASS" if ok else "FAIL")
sys.exit(0 if ok else 1)
