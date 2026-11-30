#!/usr/bin/env python3
"""Assemble the D7200 1.04 co64 cave and write an nkfw patch spec, after verifying it.

Usage, from the project root:
    python3 -I tools/cave/mkspec.py [--src tools/cave/d7200_0104_co64.S]
        [--base-spec tools/patches/D7200_0104_hq64.json] [--pkg fw/orig/D7200_0104.bin]
        [--work tmp/cave-build] [--out tools/patches/D7200_0104_hq64_co64.json] [--check-only]

Steps: llvm-mc -> llvm-objcopy (flat binary, offset = B offset) -> llvm-readelf (symbols) ->
checks -> disassembly listing (<work>/co64.lst) -> spec JSON (base spec's patches + one co64 patch).

Checks (any failure: exit 1, no spec written):
  * object has no relocations (every branch was resolved by the assembler)
  * B block read from the stock package; equals fw/dec/... if that file exists
  * every SITE: address, length and expected orig bytes match the firmware; new != orig
  * no stock branch in the site's function lands strictly inside a site
  * cave code starts at CAVE_LO, ends at or before CAVE_HI, and covers only zero bytes
  * every FW symbol: its witness address holds a stock bl/b.w to exactly that address
  * site and cave bytes decode completely as Thumb; no literal loads, no blx, no bx except bx lr,
    no other writes to pc than b/bl/cbz/cbnz/pop {..pc}
  * branch targets: sites -> cave .thumb_func entries (Thumb bit set); cave -> cave instruction
    starts, FW functions, or resume_<site> points (== end of that site)
  * DSITE (data) sites: address, length and orig bytes checked; not decoded
  * replay_<site> bytes in the cave equal that site's orig bytes
It does not build a firmware package; that's `tools/nkfw.py build`.
"""
import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import nkfw  # noqa: E402

TRIPLE = "thumbv7-none-eabi"
B_BLOCK = "b1230_104.bin"
SITE_RE = re.compile(
    r"^\s*SITE\s+(\w+)\s*,\s*(0x[0-9a-fA-F]+)\s*,\s*(\d+)\s*,\s*(0x[0-9a-fA-F]+)\s*,\s*(0x[0-9a-fA-F]+)"
    r"\s*@\s*orig\s+([0-9a-fA-F]+)\s*\|\s*(.+?)\s*$", re.M)
DSITE_RE = re.compile(
    r"^\s*DSITE\s+(\w+)\s*,\s*(0x[0-9a-fA-F]+)\s*,\s*(\d+)\s*@\s*orig\s+([0-9a-fA-F]+)\s*\|\s*(.+?)\s*$", re.M)
SYM_RE = re.compile(r"^\s*\d+:\s+([0-9a-f]+)\s+\d+\s+(\w+)\s+\w+\s+\w+\s+(\w+)\s+(\S+)\s*$")
BRANCH_MN = re.compile(r"^(b|bl|cbz|cbnz)(eq|ne|hs|cs|lo|cc|mi|pl|vs|vc|hi|ls|ge|lt|gt|le|al)?(\.w)?$")


class CheckError(Exception):
    pass


def run(cmd):
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise CheckError(f"{' '.join(map(str, cmd))} failed:\n{r.stderr.strip()}")
    return r.stdout


def symbols(obj):
    """name -> (value, type, ndx) from llvm-readelf -s."""
    out = {}
    for line in run(["llvm-readelf", "-s", "--wide", obj]).splitlines():
        m = SYM_RE.match(line)
        if m and not m.group(4).startswith("$"):
            out[m.group(4)] = (int(m.group(1), 16), m.group(2), m.group(3))
    return out


def thumb_disasm(code, va):
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    md.detail = True
    return list(md.disasm(code, va))


def branch_target(i):
    """(kind, target) for a direct branch, else None."""
    if not BRANCH_MN.match(i.mnemonic):
        return None
    imm = [op.imm & 0xFFFFFFFF for op in i.operands if op.type == 2]  # ARM_OP_IMM (signed in capstone)
    if not imm:
        raise CheckError(f"{i.address:#x}: branch without immediate target: {i.mnemonic} {i.op_str}")
    return i.mnemonic, imm[-1]


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--src", default="tools/cave/d7200_0104_co64.S")
    ap.add_argument("--base-spec", default="tools/patches/D7200_0104_hq64.json",
                    help="spec whose patches are kept unchanged in front of the co64 patch ('' = none)")
    ap.add_argument("--pkg", default="fw/orig/D7200_0104.bin")
    ap.add_argument("--dec", default="fw/dec/D7200_0104/2_b1230_104.bin", help="cross-check copy of B")
    ap.add_argument("--work", default="tmp/cave-build")
    ap.add_argument("--out", help="spec JSON to write (required unless --check-only); a pinned spec "
                                  "(one with expected_sha256) is never overwritten")
    ap.add_argument("--check-only", action="store_true", help="run every check, write no spec")
    a = ap.parse_args(argv)

    src = Path(a.src)
    work = Path(a.work)
    work.mkdir(parents=True, exist_ok=True)
    obj, flat_path, lst_path = work / "co64.o", work / "co64.flat", work / "co64.lst"
    ok = []

    def good(msg):
        ok.append(msg)

    # ---------------------------------------------------------------- assemble
    run(["llvm-mc", f"--triple={TRIPLE}", "-filetype=obj", str(src), "-o", str(obj)])
    if "There are no relocations" not in run(["llvm-readelf", "-r", obj]):
        raise CheckError("object has relocations: some branch target was not resolved by the assembler")
    good("assembled, no relocations")
    run(["llvm-objcopy", "-O", "binary", "-j", ".text", str(obj), str(flat_path)])
    flat = flat_path.read_bytes()
    sym = symbols(obj)

    def sv(name):  # section offset of a .text symbol, Thumb bit cleared
        if name not in sym or sym[name][2] == "ABS":
            raise CheckError(f"missing .text symbol {name}")
        return sym[name][0] & ~1

    def av(name):  # value of an absolute symbol
        if name not in sym or sym[name][2] != "ABS":
            raise CheckError(f"missing absolute symbol {name}")
        return sym[name][0]

    B_VA, CAVE_LO, CAVE_HI = av("B_VA"), av("CAVE_LO"), av("CAVE_HI")

    # ---------------------------------------------------------------- stock B
    pkg_bytes = Path(a.pkg).read_bytes()
    pkg = nkfw.Package(pkg_bytes)
    blk = pkg.by_name(B_BLOCK)
    if blk.role != "B":
        raise CheckError(f"{B_BLOCK} is not the B block")
    B = pkg.block(blk)
    if Path(a.dec).exists():
        if Path(a.dec).read_bytes() != B:
            raise CheckError(f"{a.dec} differs from the B block in {a.pkg}")
        good(f"B block from {a.pkg} == {a.dec}")

    def va2off(va):
        return va - B_VA

    def stock_at(va, n):
        return B[va2off(va):va2off(va) + n]

    # ---------------------------------------------------------------- FW functions
    fw = {}
    for name, (val, _t, ndx) in sym.items():
        if name.startswith("witness_"):
            fname = name[len("witness_"):]
            fva = sv(fname) + B_VA
            ins = thumb_disasm(stock_at(val, 4), val)
            bt = branch_target(ins[0]) if ins else None
            if not bt or bt[0] not in ("bl", "b.w") or bt[1] != fva:
                got = f"{ins[0].mnemonic} {ins[0].op_str}" if ins else "undecodable"
                raise CheckError(f"FW {fname}: witness {val:#x} is '{got}', expected bl/b.w to {fva:#x}")
            fw[fva] = fname
    if fw:
        good(f"{len(fw)} firmware functions confirmed by a stock bl/b.w each")

    # ---------------------------------------------------------------- cave
    # cave_start..cave_code_end = everything the source puts in the cave; an optional cave_data label
    # splits it into code (decoded and checked) and data (only reachable through adr)
    c0, c1 = sv("cave_start"), sv("cave_code_end")
    cd = sv("cave_data") if "cave_data" in sym else c1
    if not c0 <= cd <= c1:
        raise CheckError("cave_data outside cave_start..cave_code_end")
    if c0 != va2off(CAVE_LO):
        raise CheckError(f"cave_start at {c0 + B_VA:#x}, expected {CAVE_LO:#x}")
    if not c0 < c1 <= va2off(CAVE_HI):
        raise CheckError(f"cave code {c0 + B_VA:#x}..{c1 + B_VA:#x} outside {CAVE_LO:#x}..{CAVE_HI:#x}")
    if any(B[va2off(CAVE_LO):va2off(CAVE_HI)]):
        raise CheckError("cave region is not all zero in the stock firmware")
    cave_new = flat[c0:c1]
    good(f"cave code {CAVE_LO:#x}..{c1 + B_VA:#x}: {c1 - c0} of {CAVE_HI - CAVE_LO} bytes "
         f"({100 * (c1 - c0) / (CAVE_HI - CAVE_LO):.1f} %), stock bytes all zero")

    # cave .thumb_func entries
    funcs = {val & ~1: name for name, (val, t, ndx) in sym.items() if t == "FUNC"}
    for off, name in funcs.items():
        if not (sym[name][0] & 1):
            raise CheckError(f"{name}: FUNC symbol without the Thumb bit")
        if not c0 <= off < c1:
            raise CheckError(f"{name}: function outside the cave")
    funcs_va = {off + B_VA: name for off, name in funcs.items()}

    # ---------------------------------------------------------------- sites
    text = src.read_text()
    # code sites (SITE, with the enclosing stock function) and data sites (DSITE: not decoded)
    parsed = SITE_RE.findall(text) + [(nm, va, ln, None, None, o, w) for nm, va, ln, o, w in DSITE_RE.findall(text)]
    declared = {n[len("sitelen_"):] for n in sym if n.startswith("sitelen_")}
    if {p[0] for p in parsed} != declared or len(parsed) != len(declared):
        raise CheckError(f"SITE lines parsed {sorted(p[0] for p in parsed)} != SITE macros {sorted(declared)}")
    sites = []
    for name, va_s, len_s, fs_s, fe_s, orig_hex, why in parsed:
        data = fs_s is None
        va, n = int(va_s, 16), int(len_s)
        fs, fe = (None, None) if data else (int(fs_s, 16), int(fe_s, 16))
        s0, s1 = sv(f"site_{name}"), sv(f"site_{name}_end")
        if s0 != va2off(va) or s1 - s0 != n or av(f"sitelen_{name}") != n:
            raise CheckError(f"site {name}: symbols say {s0 + B_VA:#x}+{s1 - s0}, SITE line says {va:#x}+{n}")
        if data != (f"sitedata_{name}" in sym):
            raise CheckError(f"site {name}: SITE/DSITE line does not match the macro used")
        if not data and ((av(f"sitefn_{name}"), av(f"sitefnend_{name}")) != (fs, fe) or not fs <= va < va + n <= fe):
            raise CheckError(f"site {name}: function range {fs:#x}..{fe:#x} wrong")
        orig = bytes.fromhex(orig_hex)
        if len(orig) != n:
            raise CheckError(f"site {name}: orig hex has {len(orig)} bytes, length {n}")
        if stock_at(va, n) != orig:
            raise CheckError(f"site {name}: firmware has {stock_at(va, n).hex()}, source expects {orig.hex()}")
        new = flat[s0:s1]
        if new == orig:
            raise CheckError(f"site {name}: new == orig")
        if s0 < va2off(CAVE_HI) and s1 > va2off(CAVE_LO):
            raise CheckError(f"site {name} overlaps the cave")
        sites.append(dict(name=name, va=va, n=n, fs=fs, fe=fe, orig=orig, new=new, why=why, data=data))
    sites.sort(key=lambda s: s["va"])
    for x, y in zip(sites, sites[1:]):
        if x["va"] + x["n"] > y["va"]:
            raise CheckError(f"sites {x['name']} and {y['name']} overlap")
    nd = sum(s["data"] for s in sites)
    good(f"{len(sites)} patch sites ({len(sites) - nd} code, {nd} data): address, length and orig bytes "
         "match the firmware")
    data_sites = [s for s in sites if s["data"]]
    sites = [s for s in sites if not s["data"]]     # below: code sites only

    # no stock branch into the middle of a site (sweep each site's function, skipping data)
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    md.detail = True
    md.skipdata = True
    into, swept, to_start = [], 0, []
    for fs, fe in sorted({(s["fs"], s["fe"]) for s in sites}):
        for i in md.disasm(stock_at(fs, fe - fs), fs):
            bt = branch_target(i) if i.id else None
            if not bt:
                continue
            swept += 1
            for s in sites:
                if s["va"] < bt[1] < s["va"] + s["n"]:
                    into.append(f"{i.address:#x} {i.mnemonic} {bt[1]:#x} (inside site {s['name']})")
                elif bt[1] == s["va"]:
                    to_start.append(f"{i.address:#x}->{s['name']}")
    if into:
        raise CheckError("stock branch into a patched range:\n  " + "\n  ".join(into))
    good(f"no stock branch in the sites' functions lands inside a patched range ({swept} branches swept"
         + (f"; to a site start: {', '.join(to_start)}" if to_start else "") + ")")

    # ---------------------------------------------------------------- decode + control flow
    def check_code(code, va, label, allowed):
        ins = thumb_disasm(code, va)
        if sum(i.size for i in ins) != len(code):
            stop = va + sum(i.size for i in ins)
            raise CheckError(f"{label}: undecodable bytes at {stop:#x}")
        starts = {i.address for i in ins}
        for i in ins:
            m, ops = i.mnemonic, i.op_str
            if m.startswith("blx"):
                raise CheckError(f"{label} {i.address:#x}: blx not allowed ({ops})")
            if m.startswith("bx") and ops != "lr":
                raise CheckError(f"{label} {i.address:#x}: bx {ops} not allowed")
            bt = branch_target(i)
            if bt:
                if not allowed(bt[0], bt[1], starts):
                    raise CheckError(f"{label} {i.address:#x}: {m} {bt[1]:#x} is not an allowed target")
                continue
            if m.startswith("adr"):
                t = ((i.address + 4) & ~3) + [op.imm for op in i.operands if op.type == 2][-1]
                if not cd + B_VA <= t < c1 + B_VA:
                    raise CheckError(f"{label} {i.address:#x}: adr to {t:#x}, outside the cave data")
                continue
            if "pc" in ops and not (m.startswith("pop") and ops.endswith("pc}")) and m != "bx":
                raise CheckError(f"{label} {i.address:#x}: '{m} {ops}' uses pc (literal load or computed jump)")
        return ins

    # resume_<site>: the cave may b.w back to the end of that (code) site, nowhere else in stock code
    resumes = {}
    for name in sym:
        if name.startswith("resume_"):
            s = next((x for x in sites if x["name"] == name[len("resume_"):]), None)
            r = sv(name) + B_VA
            if s is None or r != s["va"] + s["n"]:
                raise CheckError(f"{name} {r:#x} is not the end of site {name[len('resume_'):]}")
            resumes[r] = name

    def cave_allowed(kind, t, starts):
        if t in starts:
            return True
        if kind in ("bl", "b.w") and t in fw:
            return True
        if kind == "b.w" and t in resumes:
            return True
        return False

    cave_ins = check_code(flat[c0:cd], CAVE_LO, "cave", cave_allowed)
    for s in sites:
        s["ins"] = check_code(s["new"], s["va"], f"site {s['name']}",
                              lambda kind, t, starts: kind in ("bl", "b.w") and t in funcs_va)
    good("site and cave code decode fully; every branch target is a cave entry, a confirmed FW "
         f"function or a resume point ({', '.join(sorted(resumes.values())) or 'none'}); "
         "no literal loads, blx or computed jumps")

    for name, (val, _t, _n) in sym.items():
        if name.startswith("replay_"):
            s = next((x for x in sites if x["name"] == name[len("replay_"):]), None)
            off = val & ~1
            if s is None or flat[off:off + s["n"]] != s["orig"]:
                raise CheckError(f"{name}: cave bytes don't replay the site's orig bytes")
            good(f"{name}: cave replays the {s['n']} replaced bytes exactly")

    # ---------------------------------------------------------------- listing
    labels = {}
    for name, (val, t, ndx) in sym.items():
        if ndx != "ABS" and not name.startswith(("site_", ".")) and name != "b_base":
            labels.setdefault((val & ~1) + B_VA, []).append(name)
    L = [f"; co64 cave + sites, generated by tools/cave/mkspec.py from {src}", ""]
    for s in sites:
        L.append(f"; site {s['name']} @ {s['va']:#x} ({s['n']} B): {s['why']}")
        for i in thumb_disasm(s["orig"], s["va"]):
            L.append(f";   orig {i.address:08x}  {i.bytes.hex():<10} {i.mnemonic:<8} {i.op_str}")
        for i in s["ins"]:
            bt = branch_target(i)
            tag = f"   -> {funcs_va.get(bt[1], '')}" if bt else ""
            L.append(f"    new  {i.address:08x}  {i.bytes.hex():<10} {i.mnemonic:<8} {i.op_str}{tag}")
        L.append("")
    for s in data_sites:
        L.append(f"; data site {s['name']} @ {s['va']:#x} ({s['n']} B): {s['why']}")
        if s["n"] % 4 == 0:
            for k in range(0, s["n"], 4):
                o, nw = (int.from_bytes(x[k:k + 4], "little") for x in (s["orig"], s["new"]))
                L.append(f";   +{k:#05x}  u32 {o:>10} -> {nw:>10}" + ("" if o != nw else "   (unchanged)"))
        else:
            L.append(f";   orig {s['orig'].hex()}  new {s['new'].hex()}")
        L.append("")
    L.append(f"; cave {CAVE_LO:#x}..{c1 + B_VA:#x}")
    for i in cave_ins:
        for lab in labels.get(i.address, []):
            L.append(f"{lab}:")
        bt = branch_target(i)
        tag = ""
        if bt:
            tag = "   -> " + (fw.get(bt[1]) or resumes.get(bt[1], ""))
        L.append(f"    {i.address:08x}  {i.bytes.hex():<10} {i.mnemonic:<8} {i.op_str}{tag}")
    lst_path.write_text("\n".join(L) + "\n")

    for m in ok:
        print("PASS  " + m)
    print(f"listing: {lst_path}")
    if a.check_only:
        print("check only: no spec written")
        return 0

    # ---------------------------------------------------------------- spec
    base = json.loads(Path(a.base_spec).read_text()) if a.base_spec else None
    if base:
        for k in ("base_file", "base_sha256"):
            if base[k] != {"base_file": Path(a.pkg).name, "base_sha256": nkfw.sha256(pkg_bytes)}[k]:
                raise CheckError(f"base spec {k} does not match {a.pkg}")
    changes = [dict(offset=f"{va2off(s['va']):#x}", orig=s["orig"].hex(), new=s["new"].hex(),
                    why=f"{s['va']:#x} {s['why']}") for s in sorted(sites + data_sites, key=lambda s: s["va"])]
    entries = ", ".join(f"{funcs[o]} {o + B_VA:#x}" for o in sorted(funcs))
    changes.append(dict(offset=f"{c0:#x}", orig="00" * len(cave_new), new=cave_new.hex(),
                        why=f"cave code {CAVE_LO:#x}..{c1 + B_VA:#x} ({len(cave_new)} B, stock zero padding "
                            f"before the L1 page table): {entries}"))
    meta = dict(re.findall(r"^@ spec-(name|notes):\s*(.+?)\s*$", text, re.M))
    spec = {
        "model": "D7200",
        "version": "1.04",
        "base_file": Path(a.pkg).name,
        "base_sha256": nkfw.sha256(pkg_bytes),
        "source": (f"Generated by tools/cave/mkspec.py from {src} (sha256 "
                   f"{hashlib.sha256(text.encode()).hexdigest()})"
                   + (f" + {Path(a.base_spec).name} (unchanged)" if base else "")
                   + ". Design: notes/findings.md, 'co64 design v1' and 'FAT32 guard design'."),
        "notes": meta.get("notes") or (
                  "co64: MOV clips past 4 GiB on exFAT get a 64-bit mdat header, 64-bit flush and moov "
                  "seeks, and co64 chunk offsets; clips under 4 GiB keep the stock layout. FAT32: the "
                  "clip-limit free space is capped at 0xF0000000, so FAT32 clips stay under 4 GiB. "
                  "No clip-length table change. NOT camera-tested."),
        "patches": (base["patches"] if base else []) + [
            {"name": meta.get("name") or "co64 + FAT32 guard (D7200 1.04 cave)", "block": B_BLOCK,
             "changes": changes}],
    }
    if not a.out:
        raise CheckError("--out is required to write a spec (or use --check-only)")
    out = Path(a.out)
    if out.exists() and json.loads(out.read_text()).get("expected_sha256"):
        raise CheckError(f"{out} is pinned (expected_sha256 = a built firmware); write a new spec instead")
    out.write_text(json.dumps(spec, indent=2) + "\n")
    print(f"spec: {out} ({len(changes)} co64 changes"
          + (f" + {sum(len(p['changes']) for p in base['patches'])} from {Path(a.base_spec).name}" if base else "")
          + ")")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (CheckError, nkfw.FwError, OSError) as e:
        print(f"FAIL  {e}", file=sys.stderr)
        sys.exit(1)
