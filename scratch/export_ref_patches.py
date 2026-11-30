#!/usr/bin/env python3
"""Scratch: export Nikon-Patch reference patch sets (patches.c) to nkfw JSON specs.

Usage: export_ref_patches.py <nkfw.py> <repo_root> <orig_dir> <out_dir> <MODEL_VER>...
"""
import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

nkfw_path, repo, orig, out_dir, *wanted = sys.argv[1:]
spec_ = importlib.util.spec_from_file_location("nkfw", nkfw_path)
nkfw = importlib.util.module_from_spec(spec_)
sys.modules["nkfw"] = nkfw  # dataclasses needs the module registered
spec_.loader.exec_module(nkfw)

repo = Path(repo)
orig = Path(orig)
out_dir = Path(out_dir)
patches_c = repo / "Nikon-Patch-JS/src/nikon_patch/patches.c"
src = patches_c.read_text()
commit = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()

arrays = {m.group(1): bytes(int(v, 16) for v in re.findall(r"0x[0-9A-Fa-f]+", m.group(2)))
          for m in re.finditer(r"uint8_t\s+(\w+)\[\]\s*=\s*\{(.*?)\};", src)}
changes = {m.group(1): (int(m.group(2)), int(m.group(3), 16), arrays[m.group(4)], arrays[m.group(5)])
           for m in re.finditer(r"struct Change\s+(\w+)\s*=\s*CHANGE\((\d+),\s*(0x[0-9A-Fa-f]+),\s*(\w+),\s*(\w+)\)", src)}
lists = {m.group(1): re.findall(r"&(\w+)", m.group(2))
         for m in re.finditer(r"struct Change const \*\s+(\w+)\[\]\s*=\s*\{(.*?)\};", src)}

out_dir.mkdir(parents=True, exist_ok=True)
for mv in wanted:
    model, ver = mv.split("_")
    base_file = f"{mv}.bin"
    base = (orig / base_file).read_bytes()
    pkg = nkfw.Package(base)
    ref = orig / "ref-webtool" / f"patched_{base_file}"
    pm = re.search(r"struct Patch\s+" + mv + r"_patches\[\]\s*=\s*\{(.*?)\n\};", src, re.S)
    plist = []
    for m in re.finditer(r'\.id\s*=\s*(\d+).*?\.name="([^"]*)".*?\.changes=(\w+)', pm.group(1)):
        pid, pname, lname = int(m.group(1)), m.group(2), m.group(3)
        chs = [changes[c] for c in lists[lname]]
        block_idxs = {c[0] for c in chs}
        assert len(block_idxs) == 1, block_idxs
        blk = pkg.blocks[block_idxs.pop()]
        plist.append({
            "name": pname,
            "nikon_patch_id": pid,
            "block": blk.name,
            "changes": [{"offset": hex(off), "orig": b.hex(), "new": a.hex(),
                         "why": f"Nikon-Patch {mv} '{pname}' change {i} of {len(chs)}"}
                        for i, (_, off, b, a) in enumerate(chs)],
        })
    doc = {
        "model": model,
        "version": f"{int(ver[:2])}.{ver[2:]}",
        "base_file": base_file,
        "base_sha256": nkfw.sha256(base),
        "expected_sha256": nkfw.sha256(ref.read_bytes()) if ref.exists() else None,
        "source": f"nikon-firmware-tools {commit} Nikon-Patch-JS/src/nikon_patch/patches.c ({mv}_patches)",
        "notes": ("Reference patch set exported from Nikon-Patch for pipeline gate 5. expected_sha256 is the "
                  f"Nikon-Patch web tool output with all patches selected (fw/orig/ref-webtool/patched_{base_file})."),
        "patches": plist,
    }
    dest = out_dir / f"{mv}.json"
    if dest.exists():
        sys.exit(f"{dest} exists; refusing to overwrite")
    dest.write_text(json.dumps(doc, indent=2) + "\n")
    print(f"wrote {dest}: {[(p['name'], p['block'], len(p['changes'])) for p in plist]}")
