"""Scratch: run the hour-field site + cave (0x9019e5ba -> cave -> 0x9019e5c6..0x9019e5d0) for every u16
seconds value. Usage: python3 -I tests/hourfmt_emu.py flat <co64.flat> | pkg <D7200_0104.bin>"""
import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests")); sys.path.insert(0, str(ROOT / "tools"))
import ucshim as U
import nkfw

B_VA = 0x90020000
mode, path = sys.argv[1], sys.argv[2]
pkg = nkfw.Package(Path(ROOT / "fw/orig/D7200_0104.bin").read_bytes())
B = bytearray(pkg.block(pkg.by_name("b1230_104.bin")))
if mode == "flat":
    flat = Path(path).read_bytes()
    for lo, hi in ((0x9019e5ba, 0x9019e5c6), (0x90277800, 0x90278000)):
        B[lo - B_VA:hi - B_VA] = flat[lo - B_VA:hi - B_VA]
else:
    p = nkfw.Package(Path(path).read_bytes())
    B = bytearray(p.block(p.by_name("b1230_104.bin")))

uc = U.Uc(U.UC_ARCH_ARM, U.UC_MODE_THUMB)
size = (len(B) + 0xfff) & ~0xfff
uc.mem_map(B_VA, size); uc.mem_write(B_VA, bytes(B))
STK = 0x20000000; uc.mem_map(STK, 0x10000)
SP = STK + 0x8000
R = [U.UC_ARM_REG_R0 + i for i in range(8)]
fails = 0
for s in range(65536):
    m, sec = divmod(s, 60)
    uc.mem_write(SP - 0x40, b"\xa5" * 0x80)
    for i, r in enumerate(R):
        uc.reg_write(r, 0x11110000 + i)
    uc.reg_write(U.UC_ARM_REG_R3, m); uc.reg_write(U.UC_ARM_REG_R1, sec)
    uc.reg_write(U.UC_ARM_REG_SP, SP)
    uc.emu_start(0x9019e5ba | 1, 0x9019e5d0, count=2000)
    pc = uc.reg_read(U.UC_ARM_REG_PC)
    mem = uc.mem_read(SP - 0x40, 0x80)
    buf = bytes(mem[0x44:0x4c])
    text = buf.split(b"\0")[0].decode("ascii", "replace")
    if s < 3600:
        want = ("%02um%02us" % (m, sec))[:6]
    else:
        h, mm = divmod(m, 60); want = "%uh%02um" % (h, mm)
    errs = []
    if pc != 0x9019e5d0: errs.append(f"pc {pc:#x}")
    if text != want: errs.append(f"text {text!r} want {want!r}")
    if uc.reg_read(U.UC_ARM_REG_R3) != SP + 4: errs.append("r3 != buf")
    if buf[6] != 0: errs.append("buf[6] != 0")
    if int.from_bytes(mem[0x40:0x44], "little") != 0x11110005: errs.append("[sp] != r5")
    if uc.reg_read(U.UC_ARM_REG_SP) != SP: errs.append("sp moved")
    for i in (4, 5, 6, 7):
        if uc.reg_read(R[i]) != 0x11110000 + i: errs.append(f"r{i} clobbered")
    if mem[:0x40] != b"\xa5" * 0x40 or mem[0x4c:] != b"\xa5" * 0x34: errs.append("write outside sp..sp+0xb")
    if errs:
        fails += 1
        if fails <= 10: print(s, errs)
    if s in (0, 59, 3599, 3600, 31200, 32400, 36000, 65535):
        print(f"{s:6d} s -> {text!r}")
print("FAIL" if fails else "PASS", f"{65536 - fails}/65536")
