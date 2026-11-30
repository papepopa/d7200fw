#!/usr/bin/env python3
"""nkfw.py - Nikon Expeed 4 firmware package tool (XOR decode, CRC, patch, rebuild).

Logic ported from simeonpilgrim/nikon-firmware-tools, Nikon-Patch-JS/src/nikon_patch
(xor.c, nikon_patch.c). Verified against the Nikon-Patch web tool output (gate 5).

Package layout, after XOR decoding:
  0x00..0x1F  unused (the encrypted file holds 0x20 spaces here)
  0x20        u32 BE block count, u32 BE header length, 2 x u32 reserved
  0x30        count x 32-byte entries: name[16], u32 BE start, u32 BE length, 8 extra bytes
  blocks      each block ends in a 2-byte big-endian CRC-16/XMODEM over the rest of the block
  trailer     bytes after the last block (16 on known models; meaning unknown, never modified)
The whole file is XORed with a fixed, position-keyed stream (its own inverse).

Subcommands:
  info PKG                      header, blocks, CRC status, round trip
  decode PKG OUTDIR             write each decoded block + manifest.json
  build BASE PATCH.json OUTDIR  patch B block(s), fix CRC, re-encode, verify, write diff report
  selftest                      gates 3/4 on fw/orig, gate 5 against Nikon-Patch web-tool outputs

Safety: build only ever modifies blocks named like 'b<digits>_<x>.bin' (B firmware),
refuses to touch CRC bytes, checks base SHA256 and original bytes first, and re-decodes
the output to prove that nothing but the listed bytes and that block's CRC changed.
"""
from __future__ import annotations

import argparse
import binascii
import hashlib
import json
import re
import struct
import sys
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_ORIG = ROOT / "fw" / "orig"
DEFAULT_PATCHES = ROOT / "tools" / "patches"
DEFAULT_XOR_REF = ROOT / "tools" / "nikon-firmware-tools" / "Nikon-Patch-JS" / "src" / "nikon_patch" / "xor.c"

# XOR key tables, copied from Nikon-Patch-JS/src/nikon_patch/xor.c (Xor_Ord1/2/3).
# The C# LocalUI has 0x100 at Xor_Ord3[10]; as a byte that is 0x00, same as here.
# `selftest` cross-checks these against the repo file.
XOR_ORD1 = bytes.fromhex(
    "e8fe46e37dab5cb9a553c4c732cd9ced94674e5b483a52b634f78e129098823c092b68a824d5109d9ad9a97f504bdd9e621c6a640211da4a6e35bda0b1d7de83"
    "5de55eccdbac18e2256907bc399714ebb273368a99b81e2eef93baeef5c57b748de1c34f41426ce6a2066f852a2f1b3808af4400336391228770b043b566e0ff"
    "30ad8fc1f4eaf9f651d6d43e04723d5478c07e26fa5658c955c8a6162384b7cb457cd87a272dca033f170b57bb3bf0491fd1868095206bc6bfaa79d275cfaed0"
    "5ff161f3fbce29650f312cfd760c4c4d60f8886da4ec9b9247a1e421fc81a7c20ea3400d8b599637e7f2771d280a8c5a159f01b3d3beb41a89e91305dfdc7119"
)
XOR_ORD2 = bytes.fromhex(
    "760f43d9dbdc9b494e42b79fec551911582369a2b868e82b91f31a34ed0a0689b2792ac8eea3b5d0fd17f9ce743947c5c15d867f6aabe5f5c996711c0925d38c"
    "0c02b1487c463e087b01546bb94fcdf1515059a4a76c3fb69dbc4c9e1637a1c06ee2da3d22cbe75b9853923690ac312421c66335b45c1f774ae40d138dc7997e"
    "813c6028f0bf822c787a5f938470ea9a8ed227e0cf6d109c560712fa269780e3e1618a75a95ade1e5e4d660eba4b2040a88f527ddfe6af6fbefc94a03a334514"
    "620087aeb38bd4caffe90488cc41d7d6bb953218f872653b29ad441bc2d81da5dd67d530a6ef2ff2832d03bd152ed17357aafb85f4640bc4f7eb38c3f605feb0"
)
XOR_ORD3 = bytes.fromhex(
    "2f2506bbe38270ce86fb003af8bf76f5c3f69d9e10eafc9cdd1246934fa6ad6894b822e1625bcf6708e7480c7e7db1a93e1bc50a11aabab2d079a5dbc66aa3d4"
    "8355879b5c27ab773642612db44d1a9f648fd5430524720241156d6e472665134995cb71ef6f2cbdfdac31de2a5e29a2bc28c756c81675e419f2be3790e83b92"
    "354bd2d7d80e518bb0ec4cb9592e6654b5d1e51e0f5ac4cdeb4e7c748efa81e27f9aa85f3289980739c0381f01e08d1df39657a00bed09188cf40d21d92378a1"
    "c1fe3c30735d4099b66c7b14cac2e68ae9ae7ad6f13da4342bda6384b3af88b74597dc20173f4a520333dfd3046991f0f9cc5044ff8058f7c9606b53a785ee1c"
)
assert len(XOR_ORD1) == len(XOR_ORD2) == len(XOR_ORD3) == 256

A_BLOCK_RE = re.compile(r"^a\d+_\w+\.bin$")
B_BLOCK_RE = re.compile(r"^b\d+_\w+\.bin$")
OFFICIAL_NAME_RE = re.compile(r"^D\d{3,4}_\d{4}\.bin$")
CHUNK = 0x10000


class FwError(Exception):
    pass


# ---------------------------------------------------------------- primitives

_KEYS: list[bytes] | None = None


def _keys() -> list[bytes]:
    """64 KiB keystream per value of the third index byte (offset >> 16)."""
    global _KEYS
    if _KEYS is None:
        base = bytes(XOR_ORD1[i & 0xFF] ^ XOR_ORD2[i >> 8] for i in range(CHUNK))
        base_int = int.from_bytes(base, "big")
        _KEYS = [(base_int ^ int.from_bytes(bytes([k]) * CHUNK, "big")).to_bytes(CHUNK, "big") for k in XOR_ORD3]
    return _KEYS


def xor(data: bytes) -> bytes:
    """Encrypt or decrypt a whole package (the stream is its own inverse)."""
    keys = _keys()
    out = bytearray(len(data))
    for off in range(0, len(data), CHUNK):
        chunk = data[off:off + CHUNK]
        key = keys[(off >> 16) & 0xFF][:len(chunk)]
        out[off:off + len(chunk)] = (int.from_bytes(chunk, "big") ^ int.from_bytes(key, "big")).to_bytes(len(chunk), "big")
    return bytes(out)


def crc16(buf) -> int:
    """CRC-16/XMODEM (poly 0x1021, init 0, no reflection), same as Nikon-Patch CrcBig."""
    return binascii.crc_hqx(buf, 0)


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def md5(b: bytes) -> str:
    return hashlib.md5(b).hexdigest()


def diff_offsets(a: bytes, b: bytes) -> list[int]:
    if len(a) != len(b):
        raise FwError("cannot diff buffers of different length")
    out = []
    for off in range(0, len(a), CHUNK):
        ca, cb = a[off:off + CHUNK], b[off:off + CHUNK]
        if ca != cb:
            out.extend(off + i for i, (x, y) in enumerate(zip(ca, cb)) if x != y)
    return out


# ---------------------------------------------------------------- package

@dataclass(frozen=True)
class Block:
    index: int
    name: str
    start: int
    length: int
    extra: bytes  # entry bytes 24..31; holds the name overflow of the D7200 '_wma' block

    @property
    def end(self) -> int:
        return self.start + self.length

    @property
    def role(self) -> str:
        if A_BLOCK_RE.match(self.name):
            return "A"
        if B_BLOCK_RE.match(self.name):
            return "B"
        return "other"


def parse_header(raw: bytes):
    if len(raw) < 0x30:
        raise FwError("file too small to be a firmware package")
    count, hlen, r1, r2 = struct.unpack_from(">4I", raw, 0x20)
    if not 1 <= count <= 16:
        raise FwError(f"implausible block count {count} (not an Expeed package, or different XOR keys?)")
    if hlen < 0x30 + 32 * count or hlen > len(raw):
        raise FwError(f"implausible header length {hlen:#x}")
    blocks = []
    for i in range(count):
        pos = 0x30 + 32 * i
        name_b = raw[pos:pos + 16].split(b"\0")[0]
        try:
            name = name_b.decode("ascii")
        except UnicodeDecodeError:
            raise FwError(f"block {i}: non-ASCII name {name_b!r}") from None
        start, length = struct.unpack_from(">2I", raw, pos + 16)
        if length < 3 or start < hlen or start + length > len(raw):
            raise FwError(f"block {i} {name!r}: bad bounds start={start:#x} length={length:#x}")
        blocks.append(Block(i, name, start, length, bytes(raw[pos + 24:pos + 32])))
    for a, b in zip(blocks, blocks[1:]):
        if b.start < a.end:
            raise FwError("blocks overlap or are out of order")
    return count, hlen, r1, r2, blocks


class Package:
    def __init__(self, data: bytes):
        self.data = bytes(data)
        self.raw = xor(self.data)
        self.count, self.header_len, self.reserved1, self.reserved2, self.blocks = parse_header(self.raw)
        self.end = self.blocks[-1].end
        self.trailer = self.raw[self.end:]

    def block(self, b: Block) -> bytes:
        return self.raw[b.start:b.end]

    def stored_crc(self, b: Block) -> int:
        return int.from_bytes(self.raw[b.end - 2:b.end], "big")

    def calc_crc(self, b: Block) -> int:
        return crc16(memoryview(self.raw)[b.start:b.end - 2])

    def crc_ok(self, b: Block) -> bool:
        return self.stored_crc(b) == self.calc_crc(b)

    def roundtrip_ok(self) -> bool:
        return xor(self.raw) == self.data

    def by_name(self, name: str) -> Block:
        hits = [b for b in self.blocks if b.name == name]
        if len(hits) != 1:
            raise FwError(f"block {name!r} not found exactly once (have: {[b.name for b in self.blocks]})")
        return hits[0]


def safe_name(b: Block) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", b.name).lstrip(".") or "block"
    return f"{b.index}_{cleaned}"


# ---------------------------------------------------------------- build

@dataclass
class BuildResult:
    base: Package
    out: bytes
    rows: list = field(default_factory=list)
    crc_rows: list = field(default_factory=list)
    checks: list = field(default_factory=list)
    diffs: list = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return all(ok for _, ok in self.checks)


def load_spec(path) -> dict:
    spec = json.loads(Path(path).read_text())
    for key in ("base_file", "base_sha256", "patches"):
        if key not in spec:
            raise FwError(f"{path}: missing key {key!r}")
    return spec


def _int(v) -> int:
    return int(v, 0) if isinstance(v, str) else int(v)


def build(base_data: bytes, spec: dict) -> BuildResult:
    if sha256(base_data) != spec["base_sha256"].lower():
        raise FwError(f"base package SHA256 {sha256(base_data)} does not match spec {spec['base_sha256']}")
    base = Package(base_data)
    if not base.roundtrip_ok():
        raise FwError("gate 3 failed on base package (decode->encode not identical)")
    bad = [b.name for b in base.blocks if not base.crc_ok(b)]
    if bad:
        raise FwError(f"gate 4 failed on base package: bad CRC in {bad}")

    raw = bytearray(base.raw)
    res = BuildResult(base=base, out=b"")
    claimed: dict[int, str] = {}
    touched: dict[int, Block] = {}

    for patch in spec["patches"]:
        pname = patch.get("name", "?")
        blk = base.by_name(patch["block"])
        if blk.role != "B":
            raise FwError(f"patch {pname!r} targets {blk.name!r} (role {blk.role}); only B firmware may be modified")
        for c_i, ch in enumerate(patch["changes"]):
            off = _int(ch["offset"])
            orig, new = bytes.fromhex(ch["orig"]), bytes.fromhex(ch["new"])
            where = f"{pname!r} change {c_i} @ {blk.name}+{off:#x}"
            if not orig or len(orig) != len(new):
                raise FwError(f"{where}: orig/new must be non-empty and the same length")
            if orig == new:
                raise FwError(f"{where}: orig == new (no-op)")
            if off < 0 or off + len(orig) > blk.length - 2:
                raise FwError(f"{where}: outside block body (the trailing CRC is off-limits)")
            a = blk.start + off
            for k in range(a, a + len(orig)):
                if k in claimed:
                    raise FwError(f"{where}: overlaps {claimed[k]}")
                claimed[k] = where
            actual = bytes(raw[a:a + len(orig)])
            if actual != orig:
                raise FwError(f"{where}: original bytes mismatch, expected {orig.hex()} found {actual.hex()}")
            raw[a:a + len(new)] = new
            touched[blk.index] = blk
            res.rows.append(dict(patch=pname, block=blk.name, block_off=off, pkg_off=a,
                                 old=orig.hex(), new=new.hex(), why=ch.get("why", "")))

    for blk in touched.values():
        old = base.stored_crc(blk)
        new = crc16(memoryview(raw)[blk.start:blk.end - 2])
        raw[blk.end - 2:blk.end] = new.to_bytes(2, "big")
        res.crc_rows.append(dict(block=blk.name, pkg_off=blk.end - 2, old=old, new=new))

    res.out = xor(bytes(raw))
    _verify(res, claimed, touched, spec)
    return res


def _verify(res: BuildResult, claimed: dict, touched: dict, spec: dict) -> None:
    base, out = res.base, res.out
    chk = res.checks.append
    o = Package(out)
    chk(("output decodes and round-trips", o.roundtrip_ok()))
    chk(("package size unchanged", len(out) == len(base.data)))
    first = base.blocks[0].start
    chk(("header and block table identical", o.raw[:first] == base.raw[:first] and o.blocks == base.blocks))
    chk(("trailer identical", o.trailer == base.trailer))
    for b in base.blocks:
        if b.index not in touched:
            chk((f"block {b.index} {b.name} ({b.role}) byte-identical", o.block(b) == base.block(b)))
    chk(("every block CRC valid in output", all(o.crc_ok(b) for b in o.blocks)))
    res.diffs = diff_offsets(base.raw, o.raw)
    allowed = set(claimed) | {k for b in touched.values() for k in (b.end - 2, b.end - 1)}
    chk(("only listed bytes and touched-block CRCs differ", set(res.diffs) <= allowed))
    chk(("encrypted diff offsets == decoded diff offsets", diff_offsets(base.data, out) == res.diffs))
    if spec.get("expected_sha256"):
        chk(("output SHA256 == spec expected_sha256", sha256(out) == spec["expected_sha256"].lower()))


def _md_cell(s: str) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")


def report_md(res: BuildResult, spec: dict, spec_path: str, base_name: str) -> str:
    b, out = res.base, res.out
    L = [f"# Build report: {spec.get('model', '?')} {spec.get('version', '?')}", "",
         "Generated by `tools/nkfw.py build`. *Block offset* is inside the decoded block; "
         "*package offset* is inside the whole file (same offset decoded or encrypted).", "",
         "| | |", "|---|---|",
         f"| Base file | `{base_name}` |",
         f"| Base SHA256 | `{sha256(b.data)}` |",
         f"| Base MD5 | `{md5(b.data)}` |",
         f"| Output SHA256 | `{sha256(out)}` |",
         f"| Output MD5 | `{md5(out)}` |",
         f"| Patch spec | `{spec_path}` |", ""]
    if spec.get("notes"):
        L += [f"> {_md_cell(spec['notes'])}", ""]
    L += ["## Changes", "",
          "| # | Patch | Block | Block offset | Package offset | Old | New | Why |",
          "|---|---|---|---|---|---|---|---|"]
    for i, r in enumerate(res.rows):
        L.append(f"| {i} | {_md_cell(r['patch'])} | `{r['block']}` | `{r['block_off']:#x}` | `{r['pkg_off']:#x}` "
                 f"| `{r['old']}` | `{r['new']}` | {_md_cell(r['why'])} |")
    L += ["", "## Checksums", "", "| Block | Package offset | Old CRC | New CRC |", "|---|---|---|---|"]
    for r in res.crc_rows:
        L.append(f"| `{r['block']}` | `{r['pkg_off']:#x}` | `{r['old']:04x}` | `{r['new']:04x}` |")
    L += ["", "## Verification", ""]
    L += [f"- [{'x' if ok else ' '}] {label}" for label, ok in res.checks]
    L += [f"- Bytes differing from base: {len(res.diffs)}", ""]
    return "\n".join(L)


# ---------------------------------------------------------------- commands

def cmd_info(args) -> int:
    path = Path(args.pkg)
    p = Package(path.read_bytes())
    print(f"file        {path}")
    print(f"size        {len(p.data)} ({len(p.data):#x})")
    print(f"sha256      {sha256(p.data)}")
    print(f"md5         {md5(p.data)}")
    print(f"header      count={p.count} header_len={p.header_len:#x} reserved={p.reserved1:#x},{p.reserved2:#x}")
    for b in p.blocks:
        st, ca = p.stored_crc(b), p.calc_crc(b)
        print(f"block {b.index}     {b.role:5} {b.name!r:20} start={b.start:#010x} len={b.length:#010x} "
              f"end={b.end:#010x} crc stored={st:04x} calc={ca:04x} {'OK' if st == ca else 'BAD'}")
        if any(b.extra):
            print(f"            extra entry bytes: {b.extra.hex()} {b.extra!r}")
    print(f"trailer     {len(p.trailer)} bytes at {p.end:#x}: {p.trailer.hex()}")
    rt = p.roundtrip_ok()
    crcs = all(p.crc_ok(b) for b in p.blocks)
    print(f"round trip  {'OK' if rt else 'FAIL'}")
    print(f"all CRCs    {'OK' if crcs else 'FAIL'}")
    return 0 if rt and crcs else 1


def cmd_decode(args) -> int:
    path = Path(args.pkg)
    p = Package(path.read_bytes())
    out = Path(args.outdir)
    if out.exists() and any(out.iterdir()):
        raise FwError(f"{out} exists and is not empty; refusing to overwrite")
    out.mkdir(parents=True, exist_ok=True)
    manifest = {"package": path.name, "size": len(p.data), "sha256": sha256(p.data), "md5": md5(p.data),
                "header_len": hex(p.header_len), "header_raw_hex": p.raw[:p.blocks[0].start].hex(),
                "trailer_offset": hex(p.end), "trailer_hex": p.trailer.hex(), "blocks": []}
    for b in p.blocks:
        fn = safe_name(b)
        data = p.block(b)
        (out / fn).write_bytes(data)
        manifest["blocks"].append({"index": b.index, "name": b.name, "role": b.role, "file": fn,
                                   "start": hex(b.start), "length": hex(b.length), "extra_hex": b.extra.hex(),
                                   "crc_stored": f"{p.stored_crc(b):04x}", "crc_valid": p.crc_ok(b),
                                   "sha256": sha256(data)})
        print(f"wrote {out / fn}  ({b.role}, {b.length:#x} bytes, crc {'OK' if p.crc_ok(b) else 'BAD'})")
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(f"wrote {out / 'manifest.json'}")
    return 0


def cmd_build(args) -> int:
    base_path, spec_path, out_dir = Path(args.base), Path(args.patch), Path(args.outdir)
    spec = load_spec(spec_path)
    if base_path.name != spec["base_file"]:
        raise FwError(f"base file is {base_path.name!r} but spec is for {spec['base_file']!r}")
    if not OFFICIAL_NAME_RE.match(base_path.name):
        print(f"warning: {base_path.name!r} does not look like an official name (e.g. D7200_0104.bin)", file=sys.stderr)
    out_bin = out_dir / base_path.name
    out_md = out_dir / "diff-report.md"
    for f in (out_bin, out_md):
        if f.exists():
            raise FwError(f"{f} already exists; refusing to overwrite")
    res = build(base_path.read_bytes(), spec)
    md = report_md(res, spec, str(spec_path), base_path.name)
    if not res.ok:
        print(md)
        raise FwError("verification failed; nothing written")
    out_dir.mkdir(parents=True, exist_ok=True)
    out_bin.write_bytes(res.out)
    out_md.write_text(md)
    print(md)
    print(f"wrote {out_bin}\nwrote {out_md}")
    return 0


def cmd_selftest(args) -> int:
    fails = 0

    def result(label: str, ok: bool) -> None:
        nonlocal fails
        print(("PASS  " if ok else "FAIL  ") + label)
        fails += not ok

    xref = Path(args.xor_ref)
    if xref.exists():
        src = xref.read_text()
        for name, tab in (("Xor_Ord1", XOR_ORD1), ("Xor_Ord2", XOR_ORD2), ("Xor_Ord3", XOR_ORD3)):
            m = re.search(name + r"\[\]\s*=\s*\{(.*?)\};", src, re.S)
            vals = bytes(int(v, 16) & 0xFF for v in re.findall(r"0x[0-9A-Fa-f]+", m.group(1))) if m else b""
            result(f"XOR table {name} matches {xref.name}", vals == tab)
    else:
        print(f"SKIP  XOR table cross-check ({xref} not found)")

    orig = Path(args.orig)
    for f in sorted(orig.glob("*.bin")):
        p = Package(f.read_bytes())
        result(f"gate 3  round trip         {f.name}", p.roundtrip_ok())
        for b in p.blocks:
            result(f"gate 4  CRC {f.name} block {b.index} {b.name}", p.crc_ok(b))

    for spec_path in sorted(Path(args.patches).glob("*.json")):
        spec = load_spec(spec_path)
        if not spec.get("expected_sha256"):
            print(f"SKIP  gate 5 {spec_path.name} (no expected_sha256)")
            continue
        res = build((orig / spec["base_file"]).read_bytes(), spec)
        for label, ok in res.checks:
            result(f"gate 5  {spec_path.name}: {label}", ok)
        ref = orig / "ref-webtool" / f"patched_{spec['base_file']}"
        if ref.exists():
            result(f"gate 5  {spec_path.name}: byte-identical to {ref.relative_to(orig)}", ref.read_bytes() == res.out)

    print("\nALL PASS" if not fails else f"\n{fails} FAILED")
    return 1 if fails else 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("info", help="show package header, blocks and CRC status")
    s.add_argument("pkg")
    s = sub.add_parser("decode", help="write decoded blocks + manifest.json to OUTDIR")
    s.add_argument("pkg")
    s.add_argument("outdir")
    s = sub.add_parser("build", help="apply a JSON patch spec to B, fix CRC, re-encode, verify")
    s.add_argument("base", help="stock package, e.g. fw/orig/D7200_0104.bin")
    s.add_argument("patch", help="patch spec JSON")
    s.add_argument("outdir", help="output folder; gets <official name>.bin + diff-report.md")
    s = sub.add_parser("selftest", help="run gates 3, 4 and 5")
    s.add_argument("--orig", default=str(DEFAULT_ORIG))
    s.add_argument("--patches", default=str(DEFAULT_PATCHES))
    s.add_argument("--xor-ref", default=str(DEFAULT_XOR_REF))
    args = ap.parse_args(argv)
    try:
        return {"info": cmd_info, "decode": cmd_decode, "build": cmd_build, "selftest": cmd_selftest}[args.cmd](args)
    except (FwError, OSError, ValueError, KeyError, json.JSONDecodeError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
