#!/usr/bin/env python3
"""Ghidra (pyghidra) driver for the Nikon D7200 bitrate-table verification.

Stages, run separately so the slow one can be monitored:

  setup  <B file> <proj dir> <proj name> <json map>   import raw binary, set base,
                                                      map RAM blocks, seed vectors, save
  analyze <proj dir> <proj name>                      run auto-analysis and save
  report  <proj dir> <proj name> <json query> <out>   xref / reader report

The JSON map describes the firmware:
  {"base": "0x90020000",
   "ram":  [{"name": "RAM1", "dst": "0x10000000", "src": "0x910c2cd8", "len": "0x30364", "perm": "rwx"}, ...],
   "bss":  [{"name": "BSS1", "start": "0x1003f5d8", "len": "0x620a8", "perm": "rw"}, ...],
   "thumb_seeds": ["0x90250426", ...]}

The JSON query describes what to look for:
  {"ranges": [{"name": "video_rec_table", "start": "0x902ccd8c", "end": "0x902ccff4"}],
   "record_size": 28,
   "funcs": ["0x902504d2", ...]}

Everything it prints/writes is a report; it never modifies firmware files.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

os.environ.setdefault("GHIDRA_INSTALL_DIR", "/opt/ghidra")

import pyghidra  # noqa: E402


def launch(heap: str = "12G") -> None:
    if not pyghidra.started():
        launcher = pyghidra.HeadlessPyGhidraLauncher(install_dir=os.environ["GHIDRA_INSTALL_DIR"])
        launcher.add_vmargs(f"-Xmx{heap}")
        launcher.start()


def i(v) -> int:
    return int(v, 0) if isinstance(v, str) else int(v)


def A(flat, v):
    """FlatProgramAPI.toAddr via hex string: the int overload is a Java int and overflows."""
    return flat.toAddr(hex(i(v)))


# --------------------------------------------------------------------- stages

def stage_setup(bin_path: str, proj_dir: str, proj_name: str, map_path: str) -> None:
    launch()
    from ghidra.app.util.opinion import BinaryLoader
    from ghidra.program.model.mem import MemoryBlock  # noqa: F401
    from java.math import BigInteger

    cfg = json.loads(Path(map_path).read_text())
    base_int = i(cfg["base"])
    Path(proj_dir).mkdir(parents=True, exist_ok=True)

    with pyghidra.open_program(bin_path, project_location=proj_dir, project_name=proj_name,
                               analyze=False, language="ARM:LE:32:v7",
                               loader=BinaryLoader, nested_project_location=False) as flat:
        prog = flat.getCurrentProgram()
        if True:  # pyghidra.open_program already holds a transaction
            base = A(flat, base_int)
            prog.setImageBase(base, True)
            mem = prog.getMemory()
            rom = mem.getBlock(base)
            rom.setName("ROM_B")
            rom.setRead(True)
            rom.setWrite(False)
            rom.setExecute(True)
            print(f"ROM_B {rom.getStart()} .. {rom.getEnd()}")

            for e in cfg.get("ram", []):
                blk = mem.createByteMappedBlock(e["name"], A(flat, e["dst"]),
                                                A(flat, e["src"]), i(e["len"]), False)
                blk.setRead("r" in e["perm"])
                blk.setWrite("w" in e["perm"])
                blk.setExecute("x" in e["perm"])
                print(f"mapped {e['name']} {blk.getStart()}..{blk.getEnd()} <- {e['src']} ({e['perm']})")

            for e in cfg.get("bss", []):
                blk = mem.createUninitializedBlock(e["name"], A(flat, e["start"]), i(e["len"]), False)
                blk.setRead("r" in e["perm"])
                blk.setWrite("w" in e["perm"])
                blk.setExecute("x" in e["perm"])
                print(f"uninit {e['name']} {blk.getStart()}..{blk.getEnd()} ({e['perm']})")

            # Seed the ARM vector table and the targets its literals point at.
            tmode = prog.getRegister("TMode")
            ctx = prog.getProgramContext()
            ctx.setValue(tmode, base, base.add(0x1F), BigInteger.ZERO)
            flat.disassemble(base)
            for off in range(0x20, 0x40, 4):
                v = mem.getInt(base.add(off)) & 0xFFFFFFFF
                if not v:
                    continue
                tgt = A(flat, v & ~1)
                if not mem.contains(tgt):
                    continue
                ctx.setValue(tmode, tgt, tgt, BigInteger.valueOf(v & 1))
                flat.disassemble(tgt)
                flat.createFunction(tgt, None)
                print(f"seed vector[{off:#x}] -> {tgt} {'thumb' if v & 1 else 'arm'}")

            for s in cfg.get("thumb_seeds", []):
                a = A(flat, s)
                ctx.setValue(tmode, a, a, BigInteger.ONE)
                flat.disassemble(a)
                flat.createFunction(a, None)
                print(f"seed thumb {a}")
        print("setup done (pyghidra saves on context exit)")


def _program_path(proj) -> str:
    folder = proj.getProjectData().getRootFolder()
    files = [f for f in folder.getFiles()]
    if not files:
        raise RuntimeError("project holds no program")
    print("program files:", [str(f.getName()) for f in files])
    return str(files[0].getPathname())


def stage_analyze(proj_dir: str, proj_name: str, log_path: str = "") -> None:
    launch()
    from ghidra.program.model.listing import Program

    proj = pyghidra.open_project(str(Path(proj_dir).resolve()), proj_name, create=False)
    try:
        path = _program_path(proj)
        with pyghidra.program_context(proj, path) as prog:
            from ghidra.app.plugin.core.analysis import AutoAnalysisManager
            from ghidra.util.task import TaskMonitor

            mgr = AutoAnalysisManager.getAnalysisManager(prog)
            with pyghidra.transaction(prog, "nk analysis options"):
                mgr.initializeOptions()  # options only exist after this
                opts = prog.getOptions(Program.ANALYSIS_PROPERTIES)
                for key in ("ARM Aggressive Instruction Finder",
                            "ARM Constant Reference Analyzer.Switch Table Recovery"):
                    if not opts.contains(key):
                        raise RuntimeError(f"analysis option not found: {key}")
                    opts.setBoolean(key, True)
                    print(f"enabled: {key}")
            mem = prog.getMemory()
            print("blocks:", [f"{b.getName()} {b.getStart()}-{b.getEnd()}" for b in mem.getBlocks()])
            print("analyzing, this takes a while ...", flush=True)
            log = pyghidra.analyze(prog)
            if log_path:
                Path(log_path).write_text(str(log))
            print("functions:   ", prog.getFunctionManager().getFunctionCount())
            print("instructions:", prog.getListing().getNumInstructions())
            print("defined data:", prog.getListing().getNumDefinedData())
            prog.save("nk analyze", TaskMonitor.DUMMY)  # program_context never saves
            print("saved to project", flush=True)
    finally:
        proj.close()
    print("analysis done")


def _fn(prog, addr):
    f = prog.getFunctionManager().getFunctionContaining(addr)
    return f


def _fname(prog, addr) -> str:
    f = _fn(prog, addr)
    return f"{f.getName()}@{f.getEntryPoint()}" if f else "<no function>"


def stage_report(proj_dir: str, proj_name: str, query_path: str, out_dir: str) -> None:
    """Report every reference that reaches the table, plus code-coverage honesty stats."""
    launch()
    from ghidra.app.decompiler import DecompInterface
    from ghidra.program.model.address import AddressSet
    from ghidra.util.task import TaskMonitor

    q = json.loads(Path(query_path).read_text())
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    proj = pyghidra.open_project(str(Path(proj_dir).resolve()), proj_name, create=False)
    try:
        path = _program_path(proj)
        with pyghidra.program_context(proj, path) as prog:
            flat_mod = __import__("ghidra.program.flatapi", fromlist=["FlatProgramAPI"])
            flat = flat_mod.FlatProgramAPI(prog)
            rm = prog.getReferenceManager()
            listing = prog.getListing()
            rec = int(q.get("record_size", 28))
            reader_funcs = {}

            with (out / "xrefs.txt").open("w") as fh:
                for r in q["ranges"]:
                    lo, hi = i(r["start"]), i(r["end"])
                    fh.write(f"=== range {r['name']} {lo:#x}..{hi:#x} ({(hi - lo) // rec} records of {rec} bytes)\n")
                    aset = AddressSet(A(flat, lo), A(flat, hi - 1))
                    dests = rm.getReferenceDestinationIterator(aset, True)
                    n_dest = 0
                    while dests.hasNext():
                        dst = dests.next()
                        n_dest += 1
                        d = int(dst.getOffset())
                        idx = (d - lo) // rec
                        fh.write(f"\n-- target {dst} (record {idx}, field +{(d - lo) % rec:#x})\n")
                        for ref in rm.getReferencesTo(dst):
                            src = ref.getFromAddress()
                            ins = listing.getInstructionAt(src)
                            kind = "insn" if ins else "data"
                            fh.write(f"   from {src} [{kind}] {ref.getReferenceType()} "
                                     f"{_fname(prog, src)}"
                                     f"{'  ' + str(ins) if ins else ''}\n")
                            if ins:
                                f = _fn(prog, src)
                                if f:
                                    reader_funcs[str(f.getEntryPoint())] = f
                            else:
                                # a literal-pool slot: find the instructions that load it
                                for r2 in rm.getReferencesTo(src):
                                    s2 = r2.getFromAddress()
                                    i2 = listing.getInstructionAt(s2)
                                    fh.write(f"      <- loaded at {s2} {_fname(prog, s2)}"
                                             f"{'  ' + str(i2) if i2 else ''}\n")
                                    f2 = _fn(prog, s2)
                                    if f2:
                                        reader_funcs[str(f2.getEntryPoint())] = f2
                    fh.write(f"\ntargets with references: {n_dest}\n")

            # callers of each reader, one level up
            with (out / "readers.txt").open("w") as fh:
                for ent in sorted(reader_funcs):
                    f = reader_funcs[ent]
                    fh.write(f"=== {f.getName()} @ {f.getEntryPoint()}  {f.getBody().getNumAddresses()} bytes\n")
                    callers = set()
                    for ref in rm.getReferencesTo(f.getEntryPoint()):
                        cf = _fn(prog, ref.getFromAddress())
                        callers.add(f"{cf.getName()}@{cf.getEntryPoint()}" if cf else f"<none>@{ref.getFromAddress()}")
                    fh.write(f"    callers: {sorted(callers)}\n")

            # decompile the functions of interest + every reader
            want = {str(A(flat, a)) for a in q.get("funcs", [])} | set(reader_funcs)
            dec = DecompInterface()
            dec.openProgram(prog)
            with (out / "decomp.c").open("w") as fh:
                for ent in sorted(want):
                    f = prog.getFunctionManager().getFunctionContaining(A(flat, int(ent, 16)))
                    if f is None:
                        fh.write(f"/* {ent}: no function */\n\n")
                        continue
                    res = dec.decompileFunction(f, 120, TaskMonitor.DUMMY)
                    code = res.getDecompiledFunction().getC() if res.decompileCompleted() else "/* decompile failed */"
                    fh.write(f"/* ==== {f.getName()} @ {f.getEntryPoint()} ==== */\n{code}\n")
            dec.dispose()

            # coverage: how much of the ROM block is actually understood
            with (out / "coverage.txt").open("w") as fh:
                fh.write(f"functions:    {prog.getFunctionManager().getFunctionCount()}\n")
                fh.write(f"instructions: {listing.getNumInstructions()}\n")
                fh.write(f"defined data: {listing.getNumDefinedData()}\n")
                for b in prog.getMemory().getBlocks():
                    if not (b.isInitialized() or b.isMapped()):
                        continue
                    bs = AddressSet(b.getStart(), b.getEnd())
                    ins_bytes = 0
                    it = listing.getInstructions(bs, True)
                    while it.hasNext():
                        ins_bytes += it.next().getLength()
                    dat_bytes = 0
                    it = listing.getDefinedData(bs, True)
                    while it.hasNext():
                        dat_bytes += it.next().getLength()
                    total = int(b.getSize())
                    fh.write(f"{b.getName():10} size {total:#x}  code {ins_bytes:#x} ({100.0 * ins_bytes / total:5.1f}%)"
                             f"  data {dat_bytes:#x} ({100.0 * dat_bytes / total:5.1f}%)"
                             f"  undefined {total - ins_bytes - dat_bytes:#x}"
                             f" ({100.0 * (total - ins_bytes - dat_bytes) / total:5.1f}%)\n")
            print("wrote", out / "xrefs.txt", out / "readers.txt", out / "decomp.c", out / "coverage.txt")
    finally:
        proj.close()


def stage_insnscan(proj_dir: str, proj_name: str, query_path: str, out_dir: str) -> None:
    """Visit every disassembled instruction: flag any operand, referenced address, or value loaded
    through a referenced literal that lands inside a range of interest."""
    launch()
    from ghidra.program.model.address import Address
    from ghidra.program.model.scalar import Scalar

    q = json.loads(Path(query_path).read_text())
    ranges = [(i(r["start"]), i(r["end"]), r["name"]) for r in q["ranges"]]

    def hit(v):
        for lo, hi, name in ranges:
            if lo <= v < hi:
                return f"{name}+{v - lo:#x}"
        return None

    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    proj = pyghidra.open_project(str(Path(proj_dir).resolve()), proj_name, create=False)
    try:
        with pyghidra.program_context(proj, _program_path(proj)) as prog:
            listing, mem = prog.getListing(), prog.getMemory()
            it = listing.getInstructions(True)
            n, rows = 0, []
            while it.hasNext():
                ins = it.next()
                n += 1
                a = ins.getAddress()
                for op in range(ins.getNumOperands()):
                    for o in ins.getOpObjects(op):
                        v = None
                        if isinstance(o, Scalar):
                            v = int(o.getUnsignedValue())
                        elif isinstance(o, Address):
                            v = int(o.getOffset())
                        if v is not None and (h := hit(v)):
                            rows.append(f"{a} operand    {h:28} {_fname(prog, a):32} {ins}")
                for ref in ins.getReferencesFrom():
                    to = ref.getToAddress()
                    if not to.isMemoryAddress():
                        continue
                    if h := hit(int(to.getOffset())):
                        rows.append(f"{a} refs-to    {h:28} {_fname(prog, a):32} {ins}")
                    if mem.contains(to) and mem.contains(to.add(3)):
                        try:
                            v = mem.getInt(to) & 0xFFFFFFFF
                        except Exception:
                            continue
                        if h := hit(v):
                            rows.append(f"{a} loads-lit  {h:28} {_fname(prog, a):32} {ins}   ; [{to}]={v:#x}")
                if n % 200000 == 0:
                    print(f"  scanned {n} instructions, {len(rows)} hits so far", flush=True)
            with (out / "insnscan.txt").open("w") as fh:
                fh.write(f"instructions scanned: {n}\n")
                for lo, hi, name in ranges:
                    fh.write(f"range {name}: {lo:#x}..{hi:#x}\n")
                fh.write(f"hits: {len(rows)}\n\n")
                fh.write("\n".join(rows) + "\n")
            print(f"scanned {n} instructions, {len(rows)} hits -> {out / 'insnscan.txt'}")
    finally:
        proj.close()


def main(argv=None) -> int:
    a = (argv or sys.argv)[1:]
    if not a:
        print(__doc__)
        return 2
    if a[0] == "setup":
        stage_setup(*a[1:5])
    elif a[0] == "insnscan":
        stage_insnscan(*a[1:5])
    elif a[0] == "report":
        stage_report(*a[1:5])
    elif a[0] == "analyze":
        stage_analyze(*a[1:4])
    else:
        print(f"unknown stage {a[0]!r}")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
