"""Scratch: run the auto-mode time field (0x9019e5ba -> cave -> 0x9019e5c6..0x9019e5d0) on a built package's B block.
Idle (+0x68 in {0,3}) and the +0xb8 != 0 state: every u16 remaining value -> remaining text.
Recording (+0x68 not 0/3): elapsed ms from [0x100bda90], capped at [0x101f0630+0x3c], /1000, cap 65535 -> text.
Usage: python3 -I tests/hourauto_emu.py <D7200_0104.bin>"""
import random
import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests")); sys.path.insert(0, str(ROOT / "tools"))
import ucshim as U
import nkfw

B_VA = 0x90020000
STRUCT = 0x102b97f4
ELAPSED = 0x100bda90
LIMIT = 0x101f0630 + 0x3c

p = nkfw.Package(Path(sys.argv[1]).read_bytes())
B = bytes(p.block(p.by_name("b1230_104.bin")))

uc = U.Uc(U.UC_ARCH_ARM, U.UC_MODE_THUMB)
uc.mem_map(B_VA, (len(B) + 0xfff) & ~0xfff); uc.mem_write(B_VA, B)
for page in (0x100bd000, 0x101f0000, 0x102b9000):
    uc.mem_map(page, 0x1000)
STK = 0x20000000; uc.mem_map(STK, 0x10000)
SP = STK + 0x8000
R = [U.UC_ARM_REG_R0 + i for i in range(8)]


def fmt(s):
    m, sec = divmod(s, 60)
    return "%02um%02us" % (m, sec) if m < 60 else "%02uh%02um" % divmod(m, 60)


def u32(v):
    return (v & 0xffffffff).to_bytes(4, "little")


fails = 0
runs = 0
shown = set()


def run(label, st68, stb8, r3, r1, elapsed, limit, want):
    global fails, runs
    runs += 1
    for page in (0x100bd000, 0x101f0000, 0x102b9000):
        uc.mem_write(page, b"\x5a" * 0x1000)
    uc.mem_write(STRUCT + 0x68, bytes([st68])); uc.mem_write(STRUCT + 0xb8, bytes([stb8]))
    uc.mem_write(ELAPSED, u32(elapsed)); uc.mem_write(LIMIT, u32(limit))
    ram_before = [bytes(uc.mem_read(pg, 0x1000)) for pg in (0x100bd000, 0x101f0000, 0x102b9000)]
    uc.mem_write(SP - 0x40, b"\xa5" * 0x80)
    for i, r in enumerate(R):
        uc.reg_write(r, 0x11110000 + i)
    uc.reg_write(U.UC_ARM_REG_R4, STRUCT)
    uc.reg_write(U.UC_ARM_REG_R3, r3); uc.reg_write(U.UC_ARM_REG_R1, r1)
    uc.reg_write(U.UC_ARM_REG_SP, SP)
    uc.emu_start(0x9019e5ba | 1, 0x9019e5d0, count=3000)
    pc = uc.reg_read(U.UC_ARM_REG_PC)
    mem = uc.mem_read(SP - 0x40, 0x80)
    buf = bytes(mem[0x44:0x4c])
    text = buf.split(b"\0")[0].decode("ascii", "replace")
    errs = []
    if pc != 0x9019e5d0: errs.append(f"pc {pc:#x}")
    if text != want: errs.append(f"text {text!r} want {want!r}")
    if uc.reg_read(U.UC_ARM_REG_R3) != SP + 4: errs.append("r3 != buf")
    if buf[6] != 0: errs.append("buf[6] != 0")
    if int.from_bytes(mem[0x40:0x44], "little") != 0x11110005: errs.append("[sp] != r5")
    if uc.reg_read(U.UC_ARM_REG_SP) != SP: errs.append("sp moved")
    if uc.reg_read(U.UC_ARM_REG_R4) != STRUCT: errs.append("r4 clobbered")
    for i in (5, 6, 7):
        if uc.reg_read(R[i]) != 0x11110000 + i: errs.append(f"r{i} clobbered")
    if mem[:0x40] != b"\xa5" * 0x40 or mem[0x4c:] != b"\xa5" * 0x34: errs.append("write outside sp..sp+0xb")
    if [bytes(uc.mem_read(pg, 0x1000)) for pg in (0x100bd000, 0x101f0000, 0x102b9000)] != ram_before:
        errs.append("RAM written")
    if errs:
        fails += 1
        if fails <= 10: print(label, st68, stb8, r3, r1, elapsed, limit, errs)
    key = (label, want)
    if len(shown) < 40 and key not in shown and (want in ("00m00s", "59m59s", "01h00m", "09h00m", "18h12m") or runs % 20011 == 0):
        shown.add(key); print(f"  {label:9s} +68={st68:#04x} +b8={stb8} -> {text!r}")
    return not errs


rng = random.Random(7200)
counts = {}


def tally(name, ok):
    a, b = counts.get(name, (0, 0)); counts[name] = (a + ok, b + 1)


# idle: every u16 remaining value, +0x68 = 0 and 3; elapsed/limit set to junk that would show if used
for st in (0, 3):
    for s in range(65536):
        m, sec = divmod(s, 60)
        tally(f"idle +68={st}", run("idle", st, 0, m, sec, 1234567, 0xffffffff, fmt(s)))
# +0xb8 != 0 while "recording": stock text kept (stock passes 0:0 here; every value checked anyway)
for s in range(65536):
    m, sec = divmod(s, 60)
    tally("b8 set", run("b8", 1, rng.choice((1, 2, 0xff)), m, sec, 4321000, 0xffffffff, fmt(s)))
# recording, +0x68 = 1: every whole second 0..65535 with a random ms part, limit high
for s in range(65536):
    e = s * 1000 + rng.randrange(1000)
    tally("rec all-s", run("rec", 1, 0, 7, 7, e, 0xffffffff, fmt(s)))
# other recording state values, edges of ms rounding, limit cap, huge elapsed (u32 cap to 65535)
for st in (2, 4, 5, 0x80, 0xff):
    for _ in range(2000):
        e = rng.randrange(65536 * 1000)
        tally(f"rec +68={st:#x}", run("rec", st, 0, 7, 7, e, 0xffffffff, fmt(e // 1000)))
for e in (0, 999, 1000, 59999, 60000, 3599999, 3600000, 32400000, 32400999, 65535999, 65536000, 0xffffffff):
    tally("rec edges", run("rec", 1, 0, 7, 7, e, 0xffffffff, fmt(min(e // 1000, 65535))))
for _ in range(20000):
    e = rng.randrange(1 << 32); lim = rng.randrange(1 << 32)
    if rng.random() < 0.5: lim = rng.randrange(40000000)
    tally("rec cap", run("rec", 1, 0, 7, 7, e, lim, fmt(min(min(e, lim) // 1000, 65535))))
tally("rec lim", run("rec", 1, 0, 7, 7, 40000000, 32400000, "09h00m"))

for k, (a, b) in counts.items():
    print(f"{'PASS' if a == b else 'FAIL'}  {k}: {a}/{b}")
print("FAIL" if fails else "PASS", f"{runs - fails}/{runs}")
