#!/usr/bin/env python3
"""Scratch: one pyghidra session that dumps, for each requested function,
decompiled C + full disassembly (addr, bytes, insn) + callers + callees,
and for each requested address range: every reference into it, plus the
functions/data bordering it. Read-only (never saves the program).

usage: deep.py <query.json> <out_dir>
query: {"funcs": ["0x..", ...], "ranges": [{"name":..,"start":..,"end":..}, ...]}
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "ghidra" / "scripts"))
import nkghidra as nk  # noqa: E402

PROJ = str(Path(__file__).resolve().parent.parent / "ghidra" / "proj")


def main(qpath, outdir):
    nk.launch()
    import pyghidra
    from ghidra.app.decompiler import DecompInterface
    from ghidra.program.model.address import AddressSet
    from ghidra.util.task import TaskMonitor

    q = json.loads(Path(qpath).read_text())
    out = Path(outdir)
    out.mkdir(parents=True, exist_ok=True)
    proj = pyghidra.open_project(str(Path(PROJ).resolve()), "d7200_0104", create=False)
    try:
        with pyghidra.program_context(proj, nk._program_path(proj)) as prog:
            from ghidra.program.flatapi import FlatProgramAPI
            flat = FlatProgramAPI(prog)
            fm, rm, listing = prog.getFunctionManager(), prog.getReferenceManager(), prog.getListing()
            dec = DecompInterface()
            dec.openProgram(prog)

            def fname(a):
                f = fm.getFunctionContaining(a)
                return f"{f.getName()}@{f.getEntryPoint()}" if f else f"<nofunc>@{a}"

            funcs = list(q.get("funcs", []))
            for fr in q.get("func_ranges", []):
                fit = fm.getFunctions(AddressSet(nk.A(flat, fr[0]), nk.A(flat, nk.i(fr[1]) - 1)), True)
                while fit.hasNext():
                    funcs.append(hex(int(fit.next().getEntryPoint().getOffset())))
            seen = set()
            funcs = [x for x in funcs if not (nk.i(x) in seen or seen.add(nk.i(x)))]
            with (out / "funcs.txt").open("w") as fh, (out / "decomp.c").open("w") as fc:
                for fa in funcs:
                    f = fm.getFunctionContaining(nk.A(flat, fa))
                    if f is None:
                        fh.write(f"#### {fa}: no function\n\n")
                        continue
                    ent = f.getEntryPoint()
                    callers = sorted({fname(r.getFromAddress()) + f" (from {r.getFromAddress()})"
                                      for r in rm.getReferencesTo(ent)})
                    callees = sorted({f"{c.getName()}@{c.getEntryPoint()}"
                                      for c in f.getCalledFunctions(TaskMonitor.DUMMY)})
                    fh.write(f"#### {f.getName()} @ {ent}  body {f.getBody().getMinAddress()}-"
                             f"{f.getBody().getMaxAddress()}\n")
                    fh.write(f"callers ({len(callers)}):\n" + "".join(f"   {c}\n" for c in callers))
                    fh.write(f"callees ({len(callees)}): {', '.join(callees)}\n")
                    it = listing.getCodeUnits(f.getBody(), True)
                    while it.hasNext():
                        cu = it.next()
                        bs = bytes((x & 0xff) for x in cu.getBytes()).hex()
                        extra = ""
                        for r in cu.getReferencesFrom():
                            to = r.getToAddress()
                            if to.isMemoryAddress():
                                tf = fm.getFunctionAt(to)
                                extra += f"  ->{to}{'(' + tf.getName() + ')' if tf else ''}"
                                d = listing.getDataAt(to)
                                if d is not None and d.getLength() == 4:
                                    try:
                                        extra += f"[={prog.getMemory().getInt(to) & 0xffffffff:#x}]"
                                    except Exception:
                                        pass
                        fh.write(f"  {cu.getAddress()}  {bs:<10} {cu}{extra}\n")
                    fh.write("\n")
                    res = dec.decompileFunction(f, 180, TaskMonitor.DUMMY)
                    code = res.getDecompiledFunction().getC() if res.decompileCompleted() else "/* decompile failed */"
                    fc.write(f"/* ==== {f.getName()} @ {ent} ==== */\n{code}\n")
            dec.dispose()

            with (out / "ranges.txt").open("w") as fh:
                for r in q.get("ranges", []):
                    lo, hi = nk.i(r["start"]), nk.i(r["end"])
                    a0, a1 = nk.A(flat, lo), nk.A(flat, hi - 1)
                    fh.write(f"=== {r['name']} {lo:#x}..{hi:#x} ({hi - lo} bytes)\n")
                    before = listing.getCodeUnitBefore(a0)
                    after = listing.getCodeUnitAfter(a1)
                    fh.write(f"   before: {before.getAddress() if before else None} {before} in {fname(before.getAddress()) if before else ''}\n")
                    fh.write(f"   after:  {after.getAddress() if after else None} {after} in {fname(after.getAddress()) if after else ''}\n")
                    fh.write(f"   function containing start: {fname(a0)}\n")
                    n = 0
                    dests = rm.getReferenceDestinationIterator(AddressSet(a0, a1), True)
                    while dests.hasNext():
                        d = dests.next()
                        for ref in rm.getReferencesTo(d):
                            n += 1
                            if n <= 40:
                                fh.write(f"   ref to {d} from {ref.getFromAddress()} {ref.getReferenceType()} {fname(ref.getFromAddress())}\n")
                    fh.write(f"   refs into range: {n}\n")
                    ins_n = 0
                    it = listing.getInstructions(AddressSet(a0, a1), True)
                    while it.hasNext():
                        it.next()
                        ins_n += 1
                    fh.write(f"   instructions inside: {ins_n}\n\n")
            print("wrote", out)
    finally:
        proj.close()


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
