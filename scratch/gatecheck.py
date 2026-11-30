#!/usr/bin/env python3
"""Scratch: decode Nikon packages, check header/CRC gates, try reproducing web-tool outputs.

Usage: gatecheck.py <repo_root> <orig_dir>
Read-only on inputs; prints results only.
"""
import binascii
import hashlib
import itertools
import re
import struct
import sys
from pathlib import Path

repo = Path(sys.argv[1])
orig = Path(sys.argv[2])
np_dir = repo / "Nikon-Patch-JS/src/nikon_patch"


def parse_tables(src):
    tabs = {}
    for name in ("Xor_Ord1", "Xor_Ord2", "Xor_Ord3"):
        m = re.search(name + r"\[\]\s*=\s*\{(.*?)\};", src, re.S)
        vals = [int(v, 16) & 0xFF for v in re.findall(r"0x[0-9A-Fa-f]+", m.group(1))]
        assert len(vals) == 256, (name, len(vals))
        tabs[name] = vals
    return tabs["Xor_Ord1"], tabs["Xor_Ord2"], tabs["Xor_Ord3"]


O1, O2, O3 = parse_tables((np_dir / "xor.c").read_text())
BASE = bytes(O1[i & 0xFF] ^ O2[(i >> 8) & 0xFF] for i in range(65536))
BASE_INT = int.from_bytes(BASE, "big")
KEYS = [(BASE_INT ^ int.from_bytes(bytes([O3[k]]) * 65536, "big")).to_bytes(65536, "big") for k in range(256)]


def xor(data):
    out = bytearray()
    for off in range(0, len(data), 65536):
        chunk = data[off:off + 65536]
        key = KEYS[(off >> 16) & 0xFF][:len(chunk)]
        out += (int.from_bytes(chunk, "big") ^ int.from_bytes(key, "big")).to_bytes(len(chunk), "big")
    return bytes(out)


def header(raw):
    count, hlen, d1, d2 = struct.unpack_from(">4I", raw, 0x20)
    ents = []
    pos = 0x30
    for _ in range(count):
        name = raw[pos:pos + 16].split(b"\0")[0].decode("ascii", "replace")
        start, ln, h1, h2 = struct.unpack_from(">4I", raw, pos + 16)
        ents.append((name, start, ln, h1, h2))
        pos += 32
    return (count, hlen, d1, d2), ents


def crc(block):
    return binascii.crc_hqx(block[:-2], 0)


def parse_patches(src, prefix):
    arrays = {m.group(1): bytes(int(v, 16) for v in re.findall(r"0x[0-9A-Fa-f]+", m.group(2)))
              for m in re.finditer(r"uint8_t\s+(\w+)\[\]\s*=\s*\{(.*?)\};", src)}
    changes = {m.group(1): (int(m.group(2)), int(m.group(3), 16), arrays[m.group(4)], arrays[m.group(5)])
               for m in re.finditer(r"struct Change\s+(\w+)\s*=\s*CHANGE\((\d+),\s*(0x[0-9A-Fa-f]+),\s*(\w+),\s*(\w+)\)", src)}
    lists = {m.group(1): re.findall(r"&(\w+)", m.group(2))
             for m in re.finditer(r"struct Change const \*\s+(\w+)\[\]\s*=\s*\{(.*?)\};", src)}
    pm = re.search(r"struct Patch\s+" + prefix + r"_patches\[\]\s*=\s*\{(.*?)\n\};", src, re.S)
    out = {}
    for m in re.finditer(r'\.id\s*=\s*(\d+).*?\.name="([^"]*)".*?\.changes=(\w+)', pm.group(1)):
        out[int(m.group(1))] = (m.group(2), [changes[c] for c in lists[m.group(3)]])
    return out


def apply(raw, ents, patchlist):
    raw = bytearray(raw)
    for (fidx, foff, b, a) in patchlist:
        base = ents[fidx][1] + foff
        if raw[base:base + len(b)] != b:
            return None, f"orig mismatch block {fidx} off {foff:#x}"
        raw[base:base + len(a)] = a
    for (_, start, ln, _, _) in ents:
        if ln > 2:
            c = crc(raw[start:start + ln])
            raw[start + ln - 2:start + ln] = c.to_bytes(2, "big")
    return bytes(raw), "ok"


patches_src = (np_dir / "patches.c").read_text()

for fn in sorted(orig.glob("*.bin")):
    data = fn.read_bytes()
    raw = xor(data)
    print(f"\n=== {fn.name}  size={len(data):#x}")
    print("  gate3 decode->encode identical:", xor(raw) == data)
    (count, hlen, d1, d2), ents = header(raw)
    print(f"  header: count={count} headerlen={hlen:#x} d1={d1:#x} d2={d2:#x}")
    end = 0
    allok = True
    for i, (name, start, ln, h1, h2) in enumerate(ents):
        blk = raw[start:start + ln]
        stored = int.from_bytes(blk[-2:], "big")
        calc = crc(blk)
        allok &= stored == calc
        end = max(end, start + ln)
        print(f"  block {i}: {name!r:20} start={start:#010x} len={ln:#010x} end={start+ln:#010x} "
              f"h1={h1:#x} h2={h2:#x} crc stored={stored:04x} calc={calc:04x} {'OK' if stored == calc else 'MISMATCH'}")
    print(f"  gate4 all block CRCs reproduce: {allok}")
    print(f"  bytes after last block: {len(raw) - end} -> {raw[end:].hex()}")
    print(f"  header region 0x00-0x30 raw: {raw[:0x30].hex()}")

    model = fn.stem  # e.g. D5300_0103
    ref = orig / "ref-webtool" / f"patched_{fn.name}"
    if ref.exists():
        refdata = ref.read_bytes()
        pats = parse_patches(patches_src, model)
        print("  web-tool patch ids:", {k: v[0] for k, v in pats.items()})
        for r in range(1, len(pats) + 1):
            for combo in itertools.combinations(sorted(pats), r):
                plist = [c for pid in combo for c in pats[pid][1]]
                out, msg = apply(raw, ents, plist)
                if out is None:
                    print(f"  gate5 combo {combo}: {msg}")
                    continue
                enc = xor(out)
                same = enc == refdata
                ndiff = sum(1 for x, y in zip(enc, refdata) if x != y) if not same else 0
                print(f"  gate5 combo {combo}: identical to web tool = {same}"
                      + ("" if same else f" ({ndiff} bytes differ)")
                      + f"  sha256={hashlib.sha256(enc).hexdigest()[:16]}…")
