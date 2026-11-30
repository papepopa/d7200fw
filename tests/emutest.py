#!/usr/bin/env python3
"""Scratch, read-only: run the cave routines of a built package in unicorn (Thumb-2), with stubbed
firmware services, and check results. Usage: python3 -I tests/emutest.py [package]"""
import re
import struct
import subprocess
import sys

sys.path.insert(0, "tools")
import nkfw  # noqa: E402
sys.path.insert(0, "tests")
from ucshim import (Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_ARM_REG_R0, UC_ARM_REG_R1,  # noqa: E402
                    UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
                    UC_ARM_REG_SP, UC_ARM_REG_LR)

PKG = sys.argv[1] if len(sys.argv) > 1 else "fw/out/d7200-0104-co64-titles/D7200_0104.bin"
B = 0x90020000
R = [UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4, UC_ARM_REG_R5,
     UC_ARM_REG_R6, UC_ARM_REG_R7]
SENT, STACK_TOP = 0x30000000, 0x20ff0000
fails = 0


def check(label, ok, detail=""):
    global fails
    fails += not ok
    print(("PASS  " if ok else "FAIL  ") + label + (f"   [{detail}]" if detail and not ok else ""))


def syms(obj):
    out = subprocess.run(["llvm-readelf", "-s", "--wide", obj], capture_output=True, text=True).stdout
    return {m.group(3): (int(m.group(1), 16) & ~1) + B for m in re.finditer(
        r"^\s*\d+:\s+([0-9a-f]+)\s+\d+\s+\w+\s+\w+\s+\w+\s+(\w+)\s+(\S+)\s*$", out, re.M) if m.group(2) != "ABS"}


S = {**syms("tmp/cave-build/co64.o"), **syms("tmp/titles-build/co64.o")}
pkg = nkfw.Package(open(PKG, "rb").read())
img = bytearray(pkg.block(pkg.by_name("b1230_104.bin")))

# ---- stubs (in the emulator's copy only)
RET1, RET = bytes.fromhex("01207047"), bytes.fromhex("7047")
STUBS = {0x90126448: ("lock", RET1), 0x90126458: ("unlock", RET), 0x900f92cc: ("cache_flush", RET),
         0x901ad234: ("fs_seek64", RET1), 0x90126332: ("cache_write", RET1), 0x9012635c: ("seek32", RET1),
         0x901b4024: ("free_bytes", RET)}
for a, (_, code) in STUBS.items():
    img[a - B:a - B + len(code)] = code

uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
uc.mem_map(B, (len(img) + 0xfff) & ~0xfff)
uc.mem_write(B, bytes(img))
uc.mem_map(0x10000000, 0x800000)
uc.mem_map(0x20000000, 0x1000000)
uc.mem_map(SENT, 0x1000)

calls, FREE = [], [0]


def on_code(u, addr, size, _):
    st = STUBS.get(addr)
    if not st:
        return
    r = [u.reg_read(x) for x in R[:4]]
    sp = u.reg_read(UC_ARM_REG_SP)
    rec = dict(name=st[0], r=r, sp=struct.unpack("<2I", u.mem_read(sp, 8)))
    if st[0] == "cache_write":
        rec["data"] = bytes(u.mem_read(r[1], r[2]))
    if st[0] == "free_bytes":
        u.reg_write(UC_ARM_REG_R0, FREE[0] & 0xFFFFFFFF)
        u.reg_write(UC_ARM_REG_R1, FREE[0] >> 32)
    calls.append(rec)


uc.hook_add(UC_HOOK_CODE, on_code)

w32 = lambda a, v: uc.mem_write(a, struct.pack("<I", v & 0xFFFFFFFF))
r32 = lambda a: struct.unpack("<I", uc.mem_read(a, 4))[0]
be32 = lambda a: struct.unpack(">I", uc.mem_read(a, 4))[0]


def call(addr, args=(), regs=None):
    calls.clear()
    for i, v in enumerate(args):
        uc.reg_write(R[i], v & 0xFFFFFFFF)
    for i, v in (regs or {}).items():
        uc.reg_write(R[i], v & 0xFFFFFFFF)
    uc.reg_write(UC_ARM_REG_SP, STACK_TOP)
    uc.reg_write(UC_ARM_REG_LR, SENT | 1)
    uc.emu_start(addr | 1, SENT, count=5_000_000)
    return [uc.reg_read(x) for x in R]


# ---- environment
VOLTAB, PATH, CTX, SLOTS = 0x103ffee0, 0x1038bac0, 0x100f09a0, 0x104062f0
WR, OBJ, FD = 0x20000000, 0x20800000, 7


def volumes(a_state, a_type, b_state, b_type):
    uc.mem_write(VOLTAB, bytes(0x110))
    for i, (nm, st, ty) in enumerate(((b"A:", a_state, a_type), (b"B:", b_state, b_type))):
        v = VOLTAB + i * 0x88
        uc.mem_write(v + 0xc, nm + b"\0")
        uc.mem_write(v + 0x38, bytes([st]))
        uc.mem_write(v + 0x3d, bytes([ty]))


def cache(pos, present=True):
    w32(CTX, 1); w32(CTX + 4, 1)
    uc.mem_write(SLOTS, bytes(4 * 32))
    uc.mem_write(OBJ, bytes(0x40))
    w32(OBJ + 8, FD); w32(OBJ + 0xc, 0x20000)
    w32(OBJ, pos); w32(OBJ + 4, pos >> 32)
    if present:
        w32(SLOTS + 4 * 3, OBJ)


def path(p):
    uc.mem_write(PATH, p + b"\0")


STOCK_CAP, TAG = 0xFBFFFFFF, 0xFC000000
GiB = 1 << 30

# ---- big_limit (direct): r7:r5 = free, out r1, everything else preserved
print("--- big_limit")
for label, vols, p, free, want in [
    ("exFAT A:, 200 GiB free -> tagged", (1, 4, 0, 0), b"A:\\DCIM\\124D7200\\DVC_3943.MOV", 200 * GiB, TAG | (200 * GiB >> 22)),
    ("FAT32 A: -> stock cap", (1, 3, 0, 0), b"A:\\DCIM\\X.MOV", 200 * GiB, STOCK_CAP),
    ("exFAT A: unmounted -> stock cap", (0, 4, 0, 0), b"A:\\DCIM\\X.MOV", 200 * GiB, STOCK_CAP),
    ("path B:, B exFAT, A FAT32 -> tagged", (1, 3, 1, 4), b"B:\\DCIM\\X.MOV", 64 * GiB, TAG | (64 * GiB >> 22)),
    ("path B:, B FAT32, A exFAT -> stock cap", (1, 4, 1, 3), b"B:\\DCIM\\X.MOV", 64 * GiB, STOCK_CAP),
    ("exFAT, free 0xFFFFFFFF (< 4 GiB) -> stock cap", (1, 4, 0, 0), b"A:\\X.MOV", 0xFFFFFFFF, STOCK_CAP),
    ("path without drive -> stock cap", (1, 4, 0, 0), b"\\DCIM\\X.MOV", 200 * GiB, STOCK_CAP),
    ("unknown drive C: -> stock cap", (1, 4, 1, 4), b"C:\\X.MOV", 200 * GiB, STOCK_CAP),
    ("free 2^48 (clamp) -> tagged 0x3FFFFFE", (1, 4, 0, 0), b"A:\\X.MOV", 1 << 48, TAG | 0x3FFFFFE),
]:
    volumes(*vols); path(p)
    keep = {0: 0x11111111, 2: 0x22222222, 3: 0x33333333, 4: 0x44444444, 6: 0x66666666}
    out = call(S["big_limit"], regs={**keep, 5: free >> 32, 7: free})
    ok = out[1] == want and all(out[i] == v for i, v in keep.items()) and out[5] == (free >> 32) and out[7] == free & 0xFFFFFFFF
    check(label, ok, f"r1={out[1]:#x} want {want:#x}")

# ---- FUN_90253fc8 end to end (site 0x90254010 -> big_limit)
print("--- FUN_90253fc8 (writer config) end to end")
REQ, OUT = 0x20100000, 0x20100100
for label, vols, free, want in [
    ("exFAT, 200 GiB free", (1, 4, 0, 0), 200 * GiB, TAG | (200 * GiB >> 22)),
    ("FAT32, 28 GiB free", (1, 3, 0, 0), 28 * GiB, STOCK_CAP),
    ("exFAT, 1 GiB free (stock min)", (1, 4, 0, 0), 1 * GiB, 1 * GiB),
]:
    volumes(*vols); path(b"A:\\DCIM\\124D7200\\DVC_3943.MOV")
    uc.mem_write(REQ, bytes(0x40)); uc.mem_write(OUT, bytes(0x40))
    w32(REQ + 8, free); w32(REQ + 12, free >> 32); w32(REQ + 0x30, 1); w32(REQ + 0x34, 1)
    call(0x90253fc8, (REQ, OUT))
    check(label, r32(OUT + 0x1c) == want, f"config[7]={r32(OUT + 0x1c):#x} want {want:#x}")

# ---- FUN_9016faa2 (site -> size_check)
print("--- FUN_9016faa2 size check (site -> size_check)")


def writer(limit, payload, est):
    uc.mem_write(WR, bytes(0x430))
    w32(WR, FD); w32(WR + 0x398, limit); w32(WR + 0x39c, payload); w32(WR + 0x3a0, est)


lim10 = TAG | (10 * GiB >> 22)
for label, lim, pay, est, pos, n, present, want in [
    ("tagged 10 GiB, 9 GiB written, +1 MiB -> fits", lim10, 9 * GiB - 0x20, 9 * GiB - 0x20 + 0x100000, 9 * GiB, 1 << 20, True, 0),
    ("tagged 10 GiB, exactly at the limit -> fits", lim10, 9 * GiB - 0x20, 9 * GiB - 0x20 + 0x100000, 9 * GiB, GiB - 0x100000, True, 0),
    ("tagged 10 GiB, one byte over -> full", lim10, 9 * GiB - 0x20, 9 * GiB - 0x20 + 0x100000, 9 * GiB, GiB - 0x100000 + 1, True, 1),
    ("tagged, u32 counters wrapped (pos 6 GiB) -> fits", lim10, (6 * GiB - 0x20) & 0xFFFFFFFF, (6 * GiB - 0x20 + 0x200000) & 0xFFFFFFFF, 6 * GiB, 1 << 20, True, 0),
    ("tagged, fd not in cache -> full", lim10, 0, 0x1000, 0x20, 16, False, 1),
    ("untagged 0xFBFFFFFF, room 0xFFFF, n 0x10000 -> full (stock)", STOCK_CAP, 0, STOCK_CAP - 0xFFFF, 0, 0x10000, True, 1),
    ("untagged 0xFBFFFFFF, room 0xFFFF, n 0xFFFF -> fits (stock)", STOCK_CAP, 0, STOCK_CAP - 0xFFFF, 0, 0xFFFF, True, 0),
    ("0xFFFFFFFF (edit path) treated as stock", 0xFFFFFFFF, 0, 0xFFFFFFF0, 0, 0x20, True, 1),
]:
    writer(lim, pay, est); cache(pos, present)
    out = call(0x9016faa2, (WR, n))
    check(label, out[0] == want, f"r0={out[0]} want {want}")
out = call(0x9016faa2, (0, 16))
check("writer NULL -> 3", out[0] == 3, f"r0={out[0]}")

# ---- movie_free_guard
print("--- movie_free_guard")
INFO = 0x20100200
for label, vols, slot, free, want in [
    ("slot 0 A: exFAT, 200 GiB -> uncapped", (1, 4, 1, 3), 0, 200 * GiB, 200 * GiB),
    ("slot 1 B: FAT32, 28 GiB -> 0xF0000000", (1, 4, 1, 3), 1, 28 * GiB, 0xF0000000),
    ("slot 1 B: exFAT, 200 GiB -> uncapped", (1, 3, 1, 4), 1, 200 * GiB, 200 * GiB),
    ("slot 0 A: unmounted -> capped", (0, 4, 1, 4), 0, 200 * GiB, 0xF0000000),
    ("slot 0 FAT32, 1 GiB -> 1 GiB", (1, 3, 1, 3), 0, GiB, GiB),
    ("slot 2 (invalid) -> capped", (1, 4, 1, 4), 2, 200 * GiB, 0xF0000000),
]:
    volumes(*vols); FREE[0] = free
    out = call(S["movie_free_guard"], (INFO, slot))
    got = out[0] | out[1] << 32
    ok = got == want and calls and calls[0]["name"] == "free_bytes" and calls[0]["r"][:2] == [INFO, 0]
    check(label, ok, f"got {got:#x} want {want:#x}")

# ---- flush_seek64
print("--- flush_seek64")
BLK = 0x20210000
uc.mem_write(OBJ, bytes(0x40)); w32(OBJ + 8, FD); w32(OBJ + 0xc, 0x20000)
w32(BLK, 0x30001); w32(BLK + 4, 0x1f0)
out = call(S["flush_seek64"], (OBJ, BLK))
want = 0x30001 * 0x20000 + 0x1f0
c = calls[0] if calls else None
ok = (out[0] == 1 and c and c["name"] == "fs_seek64" and c["r"][0] == FD and (c["r"][2] | c["r"][3] << 32) == want
      and c["sp"][0] == 0 and STACK_TOP - 0x100 < c["sp"][1] < STACK_TOP)
check(f"seek64 to {want:#x} (whence 0), returns 1", ok, str(c and (c["r"], c["sp"])))

# ---- mdat_hdr via FUN_900fe7c0
print("--- FUN_900fe7c0 (site -> mdat_hdr)")
E = 0x1_2345_6780
uc.mem_write(WR, bytes(0x430)); w32(WR, FD); cache(E)
out = call(0x900fe7c0, (WR,))
head = bytes(uc.mem_read(WR + 5, 32))
want_head = (struct.pack(">I4s4sI", 16, b"ftyp", b"qt  ", 0x20070900) + struct.pack(">I4sQ", 1, b"mdat", E - 0x10))
seeks = [c for c in calls if c["name"] == "seek32"]; writes = [c for c in calls if c["name"] == "cache_write"]
check("E >= 4 GiB: large head in writer+5, seek 0, write those 32 B, return 0",
      out[0] == 0 and head == want_head and len(seeks) == 1 and seeks[0]["r"][1:3] == [0, 0]
      and len(writes) == 1 and writes[0]["data"] == want_head, f"r0={out[0]} head={head.hex()}")
uc.mem_write(WR, bytes(0x430)); w32(WR, FD); w32(WR + 0x39c, 0x80000000); cache(0x80000020)
out = call(0x900fe7c0, (WR,))
writes = [c for c in calls if c["name"] == "cache_write"]; seeks = [c for c in calls if c["name"] == "seek32"]
check("E < 4 GiB: stock path (be32 size+8, 'mdat' at 0x18), return 0",
      out[0] == 0 and seeks and seeks[0]["r"][1] == 0x18 and writes and writes[0]["data"] == struct.pack(">I4s", 0x80000008, b"mdat"),
      f"r0={out[0]} calls={[(c['name'], c['r']) for c in calls]}")
out = call(0x900fe7c0, (0,))
check("writer NULL: stock returns 3", out[0] == 3, f"r0={out[0]}")

# ---- moov_seek
print("--- moov_seek")
uc.mem_write(WR, bytes(0x430)); w32(WR, FD); uc.mem_write(WR + 5, want_head); cache(0x20)
out = call(S["moov_seek"], (FD, 0x18 + 0x10, 0), regs={4: WR})
pos = r32(OBJ) | r32(OBJ + 4) << 32
check(f"large head: cache position set to E={E:#x}, return 1", out[0] == 1 and pos == E, f"r0={out[0]} pos={pos:#x}")
uc.mem_write(WR + 5, struct.pack(">I4s4sI4s4s", 0x18, b"ftyp", b"qt  ", 0x20070900, b"qt  ", b"niko") + struct.pack(">I4s", 0x9d36f9c0, b"mdat"))
out = call(S["moov_seek"], (FD, 0x18 + 0x9d36f9c0, 0), regs={4: WR})
seeks = [c for c in calls if c["name"] == "seek32"]
check("stock head: tail-calls FUN_9012635c(h, 0x18+size, 0)", out[0] == 1 and seeks and seeks[0]["r"][:3] == [FD, 0x18 + 0x9d36f9c0, 0],
      f"{seeks and seeks[0]['r']}")

# ---- offs_hdr + offs_emit
print("--- offs_hdr / offs_emit")
HDR, SRC, ARR = 0x20300000, 0x20300100, 0x20400000


def track(offs):
    n = len(offs)
    uc.mem_write(SRC, struct.pack(">I4sI", 16 + 4 * n, b"stco", 0))
    uc.mem_write(HDR, bytes(0x20))
    uc.mem_write(HDR + 0xc, struct.pack(">I", n)); w32(HDR + 0x10, ARR)
    uc.mem_write(ARR, b"".join(struct.pack(">I", o & 0xFFFFFFFF) for o in offs))


for label, offs, co64 in [
    ("150 chunks crossing 4 GiB and 8 GiB -> co64", [0x20 + k * 0x3800000 for k in range(150)], True),
    ("100 chunks under 4 GiB -> stays stco", [0x20 + k * 0x1000000 for k in range(100)], False),
    ("1 chunk -> stays stco", [0x20], False),
]:
    track(offs)
    out = call(S["offs_hdr"], (HDR, SRC, 12))
    size, cc = struct.unpack(">I4s", uc.mem_read(HDR, 8))
    n = len(offs)
    ok = out[0] == HDR and ((size, cc) == ((16 + 8 * n, b"co64") if co64 else (16 + 4 * n, b"stco")))
    check("offs_hdr: " + label, ok, f"size={size} fourcc={cc}")
    blen = size - 16
    out = call(S["offs_emit"], (FD, ARR, blen, HDR))
    writes = [c for c in calls if c["name"] == "cache_write"]
    data = b"".join(c["data"] for c in writes)
    if co64:
        got = list(struct.unpack(f">{n}Q", data)) if len(data) == 8 * n else None
        ok = out[0] == 1 and got == offs and len(writes) == -(-n // 16)
        check(f"offs_emit: {n} x 64-bit offsets exact, {len(writes)} batch writes", ok, f"r0={out[0]} len={len(data)}")
        # FUN_9013d058 sends copies > 0xff B to a DMA copy that skips the D-cache; the stack is cached,
        # so every write from the cave's stack buffer must stay on the CPU-copy path (DVC_3944 bug).
        big = [(hex(c["r"][1]), c["r"][2]) for c in writes if c["r"][2] > 0xff]
        check("offs_emit: every batch write <= 0xff B (CPU copy, not the non-coherent DMA copy)", not big, f"{big[:4]}")
    else:
        ok = out[0] == 1 and len(writes) == 1 and writes[0]["r"] == [FD, ARR, blen, 0]
        check("offs_emit: stco -> one stock write (h, arr, len, 0)", ok, f"{[c['r'] for c in writes]}")

# ---- title hook via FUN_90130304
print("--- FUN_90130304 text getter (site -> title_hook)")
G = 0x101b6bf0
w32(G, 0x90b25908); w32(G + 8, 0x90b25878); w32(0x100acf3c + 0x10, 2013)
PP, LL = 0x20500000, 0x20500004


def getstr(lang, sid):
    call(0x90130304, (lang, sid, PP, LL))
    p, n = r32(PP), r32(LL)
    return p, bytes(uc.mem_read(p, n)).decode("utf-16-le")


for label, lang, sid, want, in_cave in [
    ("English 267", 1, 267, "PLAYBACK MENU :3", True),
    ("English 1386", 1, 1386, "MOVIE SHOOTING MENU :3", True),
    ("German 837", 2, 837, "MEIN MENÜ :3", True),
    ("German 701", 2, 701, "SYSTEM :3", True),
    ("English 268 (not a title)", 1, 268, None, False),
    ("French 267 (other language)", 3, 267, "MENU VISUALISATION", False),
    ("English id 5000 (clamped to 0)", 1, 5000, None, False),
]:
    p, s = getstr(lang, sid)
    ok = (0x90277000 <= p < 0x90278000) == in_cave and (want is None or s == want) and not (not in_cave and s.endswith(" :3"))
    check(f"{label}: {s!r}", ok, f"ptr={p:#x}")

print("\nALL PASS" if not fails else f"\n{fails} FAILED")
sys.exit(1 if fails else 0)
