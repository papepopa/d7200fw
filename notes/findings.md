# D7200 patch port: findings log

## Camera

- Body: Nikon D7200
- Firmware on camera: **C 1.04**, **L 2.009** (checked 2026-11-30)
- Nikon-Patch only recognizes D7200 **1.02**, so whether 1.04 decodes with our tools decides if a downgrade is needed.

## Original files (fw/orig/, read-only)

Hashes taken 2026-11-30, identical before and after moving into `fw/orig/`.

| File | Size (bytes) | SHA256 |
|---|---|---|
| `D7200_0102.bin` | 19876475 | `429ce030db8c9cf2f3c8d4eb026cfaa08968a3909995a49cd90217bdd484d29e` |
| `D7200_0104.bin` | 19676347 | `68cc80ff6308ab1b8cd05d3d13efee5637a0abb384996e60d5e17ffe894e8cec` |
| `D5300_0103.bin` | 23852324 | `59c893dfb15e79a8fd10507ac2aa84ffde6c6f0fea51d6a12d12e588c3d7ecff` |
| `D3300_0102.bin` | 24641548 | `0484d43a471c64c2adcb0016868fcd937183e4f0b61ec964f6f23a62ad50152a` |
| `F-D7200-V102W.exe` | 18596312 | `97692250c075db3d334a63cf54080d12d5bdbb35160260c18824cdd1f52b84b8` |
| `F-D7200-V104W.exe` | 18395616 | `958c3ff2090a2668c767974146e2dfb6c3e0cc43d3d41c94cca1b129045c597a` |
| `F-D5300-V103W.exe` | 20204088 | `2636fa5d7d3453d121ec6ad0690ab70301b75ce17c7f2b4ecca3d956f8f5eab7` |
| `F-D3300-V102W.exe` | 21354728 | `fe37673b7dddbf3004a9951ed9d1f6cef3d6505b538a132c8ccf59272306f08c` |

### Nikon-Patch web tool outputs (fw/orig/ref-webtool/, read-only)

Reference outputs for the pipeline gate (rule 5). Patch selection used in the web tool: **not yet confirmed** (diff shape suggests both LiveView no-timeout and 64 Mbps bitrate).

| File | Size (bytes) | SHA256 |
|---|---|---|
| `patched_D5300_0103.bin` | 23852324 | `0475c88fd1c72709aaf0599e42dc82f0741dc611b1f05ea073e6d5f0f2fbb5a7` |
| `patched_D3300_0102.bin` | 24641548 | `b33a62988b059f0a36fd17e771fa4972d83f173cec06736a7360c944a2df12aa` |

## Tools repo

- `tools/nikon-firmware-tools`, cloned 2026-11-30
- HEAD `89ad7354b6d721260b3e999061fefc51f3580ee0` (2026-10-27)

## First observations (encrypted packages, unverified)

Byte-level diff of stock vs web-tool output, done on the still-encrypted packages:

| Cluster | D5300 1.03 offset | D3300 1.02 offset | Shape |
|---|---|---|---|
| 1 | `0x109352` | `0xc9362` | 4 bytes (one instruction/literal?) |
| 2 | `0x10c15a` | `0xcc38a` | 4 bytes |
| 3 | `0x3daf9e` | `0x3c3a62` | 4 bytes |
| 4 | `0x1384912`–`0x1384f69` | `0x14fc336`–`0x14fc98d` | table, 24-byte stride, 2+2 bytes changed per entry (bitrate table?) |
| 5 | `0x16bf512` (size `0x16bf524`) | `0x177fffa` (size `0x178000c`) | 2 bytes, exactly 0x12 before EOF (B checksum + 16-byte trailer?) |

- Diff counts: D5300 112 bytes, D3300 108 bytes.
- The first 0x40 bytes are nearly identical across D3300, D5300 and D7200 packages (0x00–0x1F all `0x20`). This hints at a fixed position-keyed XOR stream, which would mean ciphertext diff offsets equal plaintext diff offsets. **Hypothesis only.** → **Confirmed** (see below).

---

## 2026-11-30: package format, gates, tooling

### Package format (verified on all four packages)

Source: `Nikon-Patch-JS/src/nikon_patch/{xor.c,nikon_patch.c}` and `Nikon-Patch/LocalUI/{Package.cs,CRC.cs}`.

- **XOR:** whole file, `raw[i] = enc[i] ^ Ord1[i & 0xFF] ^ Ord2[(i>>8) & 0xFF] ^ Ord3[(i>>16) & 0xFF]`. One fixed keystream for all models (D3300, D5300, D7200 1.02 and 1.04). The C# copy has `0x100` at `Xor_Ord3[10]`; as a byte that is `0x00`, same as the C copy.
- **Header (decoded):** at `0x20`: u32 BE block count, u32 BE header length, 2 × u32 reserved (0). At `0x30`: 32-byte entries `name[16]`, u32 BE start, u32 BE length, 8 extra bytes.
- **Block checksum:** last 2 bytes of every block = CRC-16/XMODEM (poly 0x1021, init 0) over the rest of the block, big-endian. Python: `binascii.crc_hqx(block[:-2], 0)`.
- **Trailer:** 16 bytes after the last block: 2 bytes + 14 zero bytes. Not CRC-XMODEM (init 0 or 0xFFFF) of the decoded or encrypted data, not a 16-bit sum. **Nikon-Patch never updates it**, and its patched D3300/D5300 files are used in the field, so it is left untouched. For the D7200 this is an assumption (no patched D7200 file has ever been flashed).
  - Side note: any CRC-XMODEM over data that includes self-CRC'd blocks is invariant under patching (linearity), so even if the trailer is some such checksum, patching cannot break it.
- **Nikon-Patch identifies inputs by MD5.** Ours match its table for D3300 1.02 (`e0d3977a…`), D5300 1.03 (`d95821aa…`), D7200 1.02 (`c782a307…`). D7200 1.04 (`eb986158…`) is not in its table.

### Block layout

| Package | Block 0 (A) | Block 1 | Block 2 (B) |
|---|---|---|---|
| D3300 1.02 | `a860_010101.bin` @`0x70` len `0xc0002` | **B** `b860_102.bin` @`0xc0072` len `0x16bff8a` | — |
| D5300 1.03 | `a930_010103.bin` @`0x70` len `0x100002` | **B** `b930_103.bin` @`0x100072` len `0x15bf4a2` | — |
| D7200 1.02 | `a1230_010200.bin` @`0x90` len `0xc0002` | `_wma_ver01.00.00` (+`crc.bin` in extra bytes) @`0xc0092` len `0x6bb37` | `b1230_102d.bin` @`0x12bbc9` len `0x11c8ea2` |
| D7200 1.04 | `a1230_010300.bin` @`0x90` len `0xc0002` | `_wma_ver01.00.00` (identical CRC `cfc4`) @`0xc0092` len `0x6bb37` | `b1230_104.bin` @`0x12bbc9` len `0x11980e2` |

- **On the D7200, B is block 2, not 1.** Block 1 is probably wireless (WMA) firmware. Patch specs therefore name the block, never an index.
- D7200 1.04 also changes the A firmware (`a1230_010200` → `a1230_010300`).

### Gates

| Package | Gate 3 (round trip) | Gate 4 (all block CRCs) | Gate 5 (web tool) |
|---|---|---|---|
| D3300 1.02 | PASS | PASS | PASS, byte-identical to `patched_D3300_0102.bin` |
| D5300 1.03 | PASS | PASS | PASS, byte-identical to `patched_D5300_0103.bin` |
| D7200 1.02 | PASS | PASS | n/a (no D7200 patches exist) |
| D7200 1.04 | PASS | PASS | n/a |

- The web-tool reference files only match when **both** patches are applied, so both were selected in the web tool.
- The web tool recomputes the CRC of every block; nkfw only recomputes touched B blocks. Same result, because all stock CRCs are valid (gate 4).

### Decision: base firmware = D7200 **1.04**

- Camera is on C1.04, and 1.04 decodes and passes gates 3/4 with the same keys, so **no downgrade needed**.
- Nikon-Patch knowing only 1.02 doesn't matter: it has zero D7200 patches.
- D7200 1.02 stays useful as a second data point (diffing 1.02 vs 1.04 to separate code from relocation noise).

### Reference patches decoded

**LiveView (15 min) no timeout** (D5300 1.03 / D3300 1.02): pure data, three little-endian u32 literals, `0x000DBBA0` (900 000 ms = 15 min) → `0x05CB2780` (97 200 000 ms = 27 h).

| Model | B offsets |
|---|---|
| D5300 1.03 | `0x92e0`, `0xc0e8`, `0x2daf2c` |
| D3300 1.02 | `0x92f0`, `0xc318`, `0x3039f0` |

On both, each 15-min literal sits next to 5-min (`0x000493E0`) and 30-min (`0x001B7740`) literals: literal pools of the functions that use them.

**Video 1080 HQ 64 Mbps** (D5300 1.03): 20 changes in B, two structures (the C# names say "be", but values are little-endian):
- 7 × 8 bytes at 16-byte stride (`0x1284e90`…`0x1284ef0`): u32 pairs in **bps**. `24 000 000 / 20 000 000` or `42 000 000 / 35 000 000` → `64 000 000 / 60 000 000`.
- 13 × 6 bytes at 24-byte stride (`0x12848a0`…`0x12849f0`): u32 + u16 in **kbps**. `24000 / 20000` or `42000 / 35000` → `64000 / 60000`.
- D3300 1.02 uses the same values at `0x143c2c4`… / `0x143c8bc`….

### D7200 LiveView: **not needed**

- The human confirmed that c4 Monitor off delay > Live view offers **5, 10, 15, 20, 30 min and No limit**, so the D7200 already supports no timeout.
- Matching evidence in D7200 B (same offsets in 1.02 and 1.04): the 15-min literal `0x000DBBA0` appears **once**, at `0x28a3a0`, inside a run of (u32, u32) pair tables at `0x28a2d0`–`0x28a414`. One of them reads `(1, 5m) (2, 10m) (3, 15m) (4, 20m) (5, 30m) (6, 0xFFFFFFFF)`. `0xFFFFFFFF` is very likely "No limit". Whether pairs are (index, value) or (value, index) is unresolved. Neighbouring tables look like the other c4 delays and the standby timer (4 s … 30 min, `0xFFFFFFFF`).
- Next target is therefore the **64 Mbps bitrate** patch.

### Tooling

- `tools/nkfw.py`, self-contained (XOR tables embedded and cross-checked against the repo's `xor.c`):
  - `info PKG`: header, blocks, roles, CRC status, trailer, round trip.
  - `decode PKG OUTDIR`: each block as `<index>_<name>` plus `manifest.json`; refuses a non-empty OUTDIR.
  - `build BASE SPEC.json OUTDIR`: writes `OUTDIR/<official name>.bin` and `OUTDIR/diff-report.md`.
  - `selftest`: gates 3, 4, 5 → currently **ALL PASS**.
- Patch spec JSON: `base_file`, `base_sha256`, optional `expected_sha256`, and `patches[]` of `{name, block, changes[{offset, orig, new, why}]}`. Offsets are relative to the named block.
- Reference specs `tools/patches/D5300_0103.json` and `D3300_0102.json` were exported from `patches.c` @ `89ad735` by `tmp/export_ref_patches.py`.
- `build` guards, each tested and refused as intended:
  - wrong base SHA256
  - original-bytes mismatch
  - target is the A block or the `_wma` block (only `b<digits>_*.bin` allowed)
  - change touches the block CRC
  - unequal orig/new length
  - no-op change
  - overlapping changes
  - `expected_sha256` mismatch
  - existing output file (no overwrite)
- After writing, `build` re-decodes and checks:
  - header, block table and trailer identical
  - untouched blocks (incl. A) byte-identical
  - all CRCs valid
  - only the listed bytes and the touched block's CRC differ
  - encrypted diff offsets == decoded diff offsets
- CLI test: building the D5300 reference into `tmp/buildtest-d5300/` gives SHA256 `0475c88f…`, identical to the web tool.

---

## 2026-11-30: 64 Mbps bitrate analysis

Decoded blocks are in `fw/dec/<pkg>/` (via `nkfw.py decode`). Code is **Thumb-2** (calls into ARM helpers via BLX). Analysis so far is capstone only: `tmp/{dump,txref,calls}.py`. Ghidra has not been used yet.

### B load address

- D7200 B, like the D5300: load base **`0x90020000`**. The reset vector at B+`0x20` = `0x90272dc0` (inside B). The version string `Ver.1.04` is at B+`0x48`.
- D7200 is not listed in `FirmwareNotes.md`. RAM relocation blocks are not mapped yet; not needed so far, because the bitrate data and its readers are all in ROM.

### D5300 1.03 reference: two separate tables

1. **kbps table = encoder rate control** at B+`0x128489c` (addr `0x912a489c`).
   - 12-byte records `(1, max kbps, avg kbps)`, index = size·120 + rate·24 + quality·12.
   - Reader at `0x900eb088` (also `0x900eb0a4`, `0x900eb12c`) does `ldm` of the 3 words, then `[cfg+0x44]` = word0 (→ `[cfg+0x24]` = 2 when nonzero), `[cfg+0xc]` = avg, `[cfg+0x10]` = max.
   - The patch changes 13 HQ records (24k/20k or 42k/35k → 64k/60k).
2. **bps table = size/time lookup** at B+`0x1284e90`.
   - 16-byte rows `(HQ max, HQ avg, N max, N avg)` per size×rate. Row = size·5 + rate.
   - Reader at `0x90146980` returns **only the max** (`ldr r0, [row, quality·8]`).
   - Literal `0x177000` sits right next to it (`0x90146c88`).
   - The patch changes 7 HQ pairs → 64M/60M.

### D7200 1.04: one table does both jobs

**Video mode record table** at B+**`0x2acd8c`** (addr `0x902ccd8c`), 22 × 28-byte records, same offset in 1.02. Record = `u16 W, u16 H, u32 rate_num, u32 rate_den, u32 gop, u32 max_bps, u32 avg_bps, u32 flag(=1)`.

| idx | mode | quality | max/avg Mbps |
|---|---|---|---|
| 0 / 1 | 1920×1080 59.94p | HQ / Normal | 42/35, 24/20 |
| 2 / 3 | 1920×1080 50p | HQ / N | 42/35, 24/20 |
| 4 / 5 | 1920×1080 29.97p | HQ / N | 24/20, 12/10 |
| 6 / 7 | 1920×1080 25p | HQ / N | 24/20, 12/10 |
| 8 / 9 | 1920×1080 23.976p | HQ / N | 24/20, 12/10 |
| 10 / 11 | 1280×720 59.94p | HQ / N | 24/20, 12/10 |
| 12 / 13 | 1280×720 50p | HQ / N | 24/20, 12/10 |
| 14 / 15 | 1280×720 29.97p | HQ / N | 12/10, 8/6 |
| 16 / 17 | 1280×720 25p | HQ / N | 12/10, 8/6 |
| 18 / 19 | 640×424 29.97p | HQ / N | 8/7, 5/4 |
| 20 / 21 | 640×424 25p | HQ / N | 8/7, 5/4 |

Records 14–21 are not selectable in the D7200 movie menu (as far as known).

Readers (from a literal-pool scan, a BL/BLX scan of all of B, and a MOVW/MOVT scan, which found none):

- **`0x90250426` mode→index mapper:** r0 = size (0 = 1080, 1 = 720, 2 = 640×424), r1 = rate (0 = 60, 1 = 50, 2 = 30, 3 = 25, 4 = 24), r2 = quality (0 → even = HQ). Returns idx 0..0x15.
- **`0x902504d2` record copy:** `memcpy(dst, table + idx·28, 28)` (the only load of the table literal, at `0x90250518`). Called from 4 places:
  - `0x90088ff8` **remaining recording time**: (free bytes − 4 MB) / (max_bps/8 + 512 + audio B/s {0, `0x2ee00`, `0x5333`}) − 2 s, capped at `0x587c7` s. Literals `0x587c7`, `0x2ee00` and **`0x177000`** sit right after it (`0x9008919c`–`0x900891a0`). This is the module equivalent to the D5300 bps-table reader, which has `0x177000` next to it too.
  - `0x90089086` clip **size estimate**: (max_bps/8 + 512) × (ms/1000 + 2) + 4 MB.
  - `0x90089114` **getter**: returns max_bps (= the D5300 bps lookup).
  - `0x9008a3c4` **encoder config builder**: copies W, H, num, den, gop, max, avg, flag into the config struct (`[cfg+0x10]`…`[cfg+0x2c]`) (= the D5300 kbps reader).
- **`0x902504f4`**: returns `gop` (tail-called from `0x90089110`).

**Conclusion:** the D5300's two patched tables (encoder kbps + bps used for size/time) map onto this single table on the D7200. Changing max/avg of the HQ records covers both, and the remaining-time display updates automatically.

### Draft patch: `tmp/D7200_0104_hq64.draft.json` (not yet built to `fw/out/`)

- 7 changes, the user-selectable HQ records 0, 2, 4, 6, 8, 10, 12: 8 bytes at record+0x10 → `0090d003 00879303` (64 000 000 / 60 000 000), the same values as the D5300 patch.
- B offsets: `0x2acd9c`, `0x2acdd4` (were 42/35); `0x2ace0c`, `0x2ace44`, `0x2ace7c`, `0x2aceb4`, `0x2aceec` (were 24/20).
- B CRC `c8cc` → `c6c0` at package offset `0x12c3ca9`.
- In-memory dry run: all checks pass, 48 bytes differ, output SHA256 would be `1299ab8a484951a523fc46232ffbd474796fdc116ce72a2445525717bd95d250`.

### Confidence

- That the table holds the video bitrate per mode/quality: **high** (W×H, frame rates, GOP = fps/2 and the bitrate ladder all match the manual's modes; the mapper semantics are consistent).
- That these are the only readers: **medium-high** (literal, BL/BLX and MOVW/MOVT scans; no full Ghidra xref pass; an indirect pointer copy elsewhere can't be fully ruled out).
- That the camera records ~64 Mbps without side effects: **medium**. Same Expeed 4 generation, same values field-proven on the D5300/D3300, but never run on a D7200.

### Known risks and unknowns

- The card needs a sustained ≥ 8 MB/s write speed (U3 recommended).
- 64 Mbps peak is slightly above the H.264 High-profile Level 4.2 cap (62.5 Mbps); the D5300 patch does the same and plays fine in practice.
- Larger files: 4 GB ≈ 8.5 min at 64 Mbps. How the D7200 handles the 4 GB / 29:59 limits at this rate is untested.
- `0x177000` (1.5 MB) next to the remaining-time code: purpose unknown, but the D5300 has the same constant in the same spot and works at 64 Mbps.
- 1080p50/60 on the D7200 is 1.3× crop only; the encoder load is assumed similar to the D5300's 1080p60.

---

## 2026-11-30: exhaustive verification

### Byte-level exhaustive scan (`tmp/exhaustive.py`, independent of Ghidra)

Over the whole decoded B block of D7200 1.04:

1. **Words pointing into the table** (`0x902ccd8c`–`0x902ccff4`), tested at *every* byte alignment, not just 4-aligned: **3 hits, only 1 of them aligned.**
   - `B+0x230518` (addr `0x90250518`) → `0x902ccd8c` = record 0, field +0. This is the single literal-pool slot, loaded only by `0x902504e2` and `0x90250502` (inside the two accessor functions `0x902504d2` and `0x902504f4`).
   - `B+0xb81536` and `B+0xc6e38a` are **unaligned** and sit inside dense non-code data (hex dumps look like compressed/entropy-coded blobs). Coincidental byte sequences, not pointers.
2. **Every (max, avg) bitrate pair used by the table** — 42/35, 24/20, 12/10, 8/6, 8/7, 5/4 Mbps — occurs in B **only inside the table**. Zero occurrences anywhere else. So there is no second bitrate table, and no duplicated copy of this one.
3. **Frame-size words** (`1920x1080`, `1280x720`, `640x424`) occur in other tables (notable clusters at `B+0x288e38`, `B+0x2c45c0`, `B+0xca5630`, several with a 440-byte stride), but those hold only `(resolution, id, fps)` triples or plain resolution lists — **no bitrates** (consistent with point 2). Example: `B+0x288e38` = `(720x1280, 5, 60) (1080x1920, 0x10, 60) (1080x1920, 0x11, 50) …`.
4. **The table is byte-identical between D7200 1.02 and 1.04**, at the same offset. The patch therefore ports to 1.02 unchanged, apart from the block name and the CRC.

### Ghidra setup (`ghidra/scripts/nkghidra.py`, `ghidra/d7200_0104.map.json`)

pyghidra 3.2.0 / Ghidra 12.2, ARM:LE:32:v7, image base `0x90020000`.

D7200 1.04 RAM map, read out of the B reset handler at `0x90272dc0` (same 4-copy shape as the D5300, whose extracted map matches `FirmwareNotes.md` exactly, which validates the extraction method):

| Block | RAM | Length | Source in B | Perms |
|---|---|---|---|---|
| RAM1_code | `0x10000000` | `0x30364` | `0x910c2cd8` (B+`0x10a2cd8`) | rwx |
| RAM2_data | `0x10030364` | `0xf274` | `0x910f303c` (B+`0x10d303c`) | rw |
| RAM3_word | `0x100a1680` | `0x4` | `0x91164360` (B+`0x1144360`) | rw |
| RAM4_data | `0x100a1a80` | `0x53d5c` | `0x91164380` (B+`0x1144380`) | rw |

Plus uninitialized BSS fillers at `0x1003f5d8`, `0x100a1684` and `0x100f57dc` so references into RAM resolve. Mapping RAM1 matters for completeness: without it, a reader living in relocated kernel code would be invisible.

Stages: `setup` (import, base, byte-mapped RAM blocks, seed the ARM vector table + the known Thumb entry points), `analyze` (auto-analysis with **ARM Aggressive Instruction Finder** enabled, so stray code is still disassembled), `report` (every reference reaching the table, two levels deep through literal pools; callers; decompilation; and a code/data/undefined coverage breakdown per block, as an honesty check on how much of B was actually understood).

### Build: `fw/out/d7200-0104-hq64mbps/`

Spec `tools/patches/D7200_0104_hq64.json`, built with `tools/nkfw.py build`. All verification checks pass; 48 bytes differ (7 × 8 bytes + the 2-byte B CRC). See that folder's `diff-report.md` and `README.md`.

- Output SHA256 `1299ab8a484951a523fc46232ffbd474796fdc116ce72a2445525717bd95d250`, MD5 `ebcf83b21177728a7a77c1f34b383a64`.
- Semantic recheck of the built file: re-decoded, all 22 records parsed; the 7 HQ records read 64/60 Mbps, the other 15 are unchanged.

### Ghidra results (D7200 1.04)

Project `ghidra/proj` (`d7200_0104`). Pyghidra gotchas hit on the way:
- `FlatProgramAPI.toAddr(int)` overflows for `0x9xxxxxxx`; pass a hex string.
- `open_program` already holds a transaction.
- `open_project` needs an absolute path.
- `program_context` never saves.
- Analysis options only exist after `AutoAnalysisManager.initializeOptions()`.

**Analysis:** 21 482 functions, 1 033 727 instructions, 81 663 defined data, with *ARM Aggressive Instruction Finder* and *ARM Constant Reference Analyzer → Switch Table Recovery* enabled.

Coverage:

| Block | Code | Data | Undefined |
|---|---|---|---|
| RAM1_code | 92.9 % | 4.2 % | 2.9 % |
| ROM_B | 14.5 % (2.7 MB) | 9.4 % | 76.2 % |

The undefined part is mostly resources and compressed blobs. The byte-level scans cover those bytes anyway.

**Reference manager alone is not enough.** Ghidra's reference database had a single link into the table (the GOP read `ldr r0,[r0,#0xc]` at `0x9025050c`). The literal at `0x90250518` stays undefined bytes (not a typed pointer, since *Create Data from pointer* is off), so the record-copy path has no stored reference. Hence the instruction-level scan.

**Instruction-level scan** (`nkghidra.py insnscan`, `ghidra/d7200_0104.insnscan.json`): every instruction's operands, referenced addresses, and values loaded through referenced literals. 21 hits, all expected:
- table address loaded only at `0x902504e2` (`FUN_902504d2`) and `0x90250502` (`FUN_902504f4`), both from literal `0x90250518`
- GOP field read at `0x9025050c`
- `FUN_902504d2` called only at `0x90089008`, `0x9008909a`, `0x90089122`, `0x9008a3d4`
- `FUN_902504f4` reached only by `b.w` at `0x90089110` (`FUN_90089108`)
- mapper `FUN_90250426` called only from the two accessors

This matches the independent byte-level scans exactly. Those scans were extended to B.W / B<cond>.W tail calls, Thumb `|1` function pointers and ARM-mode MOVW/MOVT, all with zero extra hits (`tmp/branches.py`).

**Decompiler confirms the reader semantics.** The encoder config `FUN_9008a3c4` stores `cfg[9] = max_bps`, `cfg[10] = avg_bps`; the time and size code uses `max_bps >> 3`; the getter returns `max_bps`. So the patched values reach the encoder and the time/size math directly.

**Clamp search** (`ghidra/d7200_0104.bitrates.json`): every instruction-level constant in 20–200 M (bps) or 20 k–200 k (kbps) was checked.
- 16 round bps values; every one decompiled and identified:
  - `FUN_10018544` / `FUN_10018c70` and their ROM copies: kernel clock/device init (400/200/50/48 MHz)
  - `FUN_90076604` → `FUN_9003483e`: 50 MHz timer reloads on IRQ `0x31`/`0x32`
  - `FUN_90075d94` / `FUN_90021ce6`: 100 MHz device init and serial divider
  - `FUN_900af5ea`: geometry math
  - `FUN_900e7c76`: ×12-stride still-image buffer-size table
  - `FUN_900d0628` / `FUN_900d0a0e`: a metadata record writer with a fixed value
  - `FUN_9017c35a`: number formatter with a powers-of-ten table
  - `FUN_910f6a88`: aggressive-finder junk inside RAM2 *data* source bytes
- No `42000`/`35000` anywhere in code. The six `24000` hits are frame-rate numerators (`movw #0x5dc0` near frame-rate code).
- **Nothing caps a video bitrate.**

**Neighbour structures can't spill into the table:**
- `0x902ccc40`–`0x902cccd8`: string (ptr, len) table + ops tables of Thumb function pointers.
- `0x902ccd50` / `0x902ccd68`: cumulative days per month (normal / leap year) + default date 2013-01-01 at `0x902ccd80`. Users `FUN_901fe2d0`, `FUN_901fe33c` (month loop bounded `< 0xb`) and `FUN_901fe584` read at most `0x902ccd88`+4 → the last byte touched is `0x902ccd8b`, one before record 0.
- `0x902ccff4`: two 3-word sets (`0x1010000N`), then `"NIKON D7200"` at `0x902cd00c`. Users `FUN_90250750` / `FUN_90250adc` read only positive offsets `+0`…`+0x14`.

**Verdict:** every path to the video bitrate values is accounted for. The only remaining uncertainty is runtime: whether the D7200's encoder hardware sustains 64 Mbps cleanly. That can only be settled on the camera.

---

## 2026-11-30: clip length limits and the 4 GB problem

### Per-mode max clip length table

At B+**`0x2ddd98`** (addr `0x902fdd98`): u32 milliseconds, index **size·10 + rate·2 + quality** (30 slots, quality 0 = High).
- Read only by `FUN_90111936`: one literal at `0x90111d9c`, loaded once at `0x901119a2`.
- Not changed by the 64 Mbps patch.

| Mode | High quality | Normal |
|---|---|---|
| 1080p 59.94/50 | **10 min** (`600000`) | 20 min |
| 1080p 29.97/25/23.976 | **20 min** (`1200000`) | 29:59 (`1799000`) |
| 720p 59.94/50 | **20 min** | 29:59 |
| 720p 30/25, 640×424 | 29:59 | 29:59 |

HQ table offsets for the 7 patched modes: `0x2ddd98`, `0x2ddda0`, `0x2ddda8`, `0x2dddb0`, `0x2dddb8`, `0x2dddc0`, `0x2dddc8`.

### How the clip limit is enforced

- `FUN_901119b4` (recording) and `FUN_901137ea` (menu display): clip limit = **min(table value, remaining card time)**, where remaining card time = `FUN_90088ff8` = (free − 4 MB) / (max_bps/8 + 512 + audio).
- A special case (`state+0xc == 2`) caps at `0x2bf20` = 180 000 ms = 3 min.
- `FUN_90113912` is the time-lapse estimator (interval/duration → frames → length ≥ 1 s; size via `FUN_90089086`). That's the only user of the size estimate.

**Stock design:** every limit keeps a clip under 4 GB at the max bitrate (42 Mbps × 10 min ≈ 3.3 GB, 24 Mbps × 20 min ≈ 3.8 GB, LPCM audio 192 000 B/s included).

### The MOV writer is 32-bit only

- The firmware knows the fourcc `stco` (`0x900fddd8`, `0x900fe2bc`) but has **no `co64`**: no 64-bit chunk offsets.
- `FUN_900fe7c0` writes the `mdat` header at file offset `0x18` as `u32 size = writer[0x39c] + 8`.
- Running sizes `writer+0x39c` (mdat payload) and `writer+0x3a0` (file total) are only ever updated with plain 32-bit `+=` (`FUN_900fcd08`, `FUN_900fcf72`, `FUN_901261aa`, `FUN_900fcdec`, `FUN_900fcf00`, `FUN_900fd1c6`, `FUN_900fe8f0`). They are never compared against a limit.
- `FUN_900feee8` (the only non-update reader of `+0x3a0`) is part of file creation, called from the movie-file open paths `FUN_902533f6` / `FUN_90253a82`.
- **No 4 GB stop or split was found.** Nikon relies on the time table alone.

### Consequence for the 64 Mbps patch

- The time limits stay at 10 / 20 min.
- 4 GiB is reached after ≈ **8 min 44 s** at 64 Mbps peak (8.19 MB/s), or ≈ 9 min 18 s at 60 Mbps average. VBR means simple scenes run longer.
- A clip that crosses 4 GB will very likely produce a **broken MOV**:
  - the 32-bit mdat size and `stco` offsets wrap
  - on an exFAT SDXC card the data is written, but the index is wrong
  - on FAT32 the write fails at 4 GB
- **Safe:** ≤ ~8.5 min per HQ clip.
- **Proposed follow-up (not applied):** set the 7 HQ slots in the length table to 8 min (`480000` = `0x00075300`). At 64 Mbps peak that's 3.93 GB, about 8 % under 4 GiB. Same data-only style as Nikon's own limits, and it makes the patch safe by construction.

> **Correction (later the same day):** the "FAT32 write fails" branch above doesn't apply. The camera formats SDXC as **exFAT** (confirmed below). And the exFAT case is *worse* than "only the index wraps": the `moov` overwrites part of the clip. See the next section.

---

## 2026-11-30: feasibility study, files > 4 GB (`co64`) — read-only

### Filesystem: the camera writes exFAT

- **Empirical:** the user's 256 GB SanDisk Ultra (U1/A1), formatted in-camera, reads as `exfat 1.0`, label `NIKON D7200` (`lsblk -f`). The card currently holds only an empty `DCIM`, so there are no movie files to cross-check against yet.
- **Code:**
  - `FUN_9028ad94` validates an exFAT boot sector. It checks the jump `EB 76 90`, the name `"EXFAT   "` **byte by byte** (which is why no `EXFAT` string exists anywhere in the firmware), 64-bit `PartitionOffset`/`VolumeLength`, FAT offset/length, cluster heap/count, root cluster, the `0x16cc`-byte up-case table, the sector/cluster shifts, one FAT, drive `0x80`, and `55 AA`. That is the SD-Association standard layout.
  - `FUN_900ae68e` is the exFAT boot-region checksum (rotate right, skipping bytes 106/107/112). It sits next to the second `"FAT32"` string (`0x900adfe4`), so the main FS module lives around `0x900ad000`–`0x900af000`.
  - The other FAT code (`FUN_90040f64`, `FUN_900414ca`, labels at `0x90041390`) is a FAT12/16/32 format/BPB-parse path (cluster-count thresholds, FAT writing).
- **Lesson:** a missing string is not proof. My first "FAT-only" conclusion was wrong.

### File-I/O layer

- **Write** `FUN_900f9058`: a buffered write cache feeding a writer task. It tracks the file position as **64 bits** (low/high words, 64-bit divide by block size), so sequential writes past 4 GiB are structurally possible.
- **Seek** `FUN_900f918a`: sets the position to `{offset, 0}`, **high word forced to 0**.
- **Seek wrapper** `FUN_9012635c(handle, offset, hi)`: fails unless `hi == 0`.
- Net effect: **only the first 4 GiB is seekable**. Writing *sequentially* beyond it is plausible; whether the exFAT driver's own `DataLength` handling is 64-bit was not traced, but is likely.

### MOV finalize order (`FUN_900fe80c`)

1. `FUN_900fe7c0`: seek to `0x18`, write the `mdat` header `{u32 payload+8, 'mdat'}`.
2. Build the `moov`: `FUN_900fe6ec`, `FUN_900fe526`, `FUN_900fdeba` (video trak tables: `stsc` = n·12+16, `stco` = n·4+16, 32-bit sizes), `FUN_900fd994`.
3. **`FUN_900fd3d2`**: seek to **`0x18 + be32(mdat size)`**, then write every `moov` atom sequentially. Close via `FUN_900fd37c`.

### Consequence for any clip over 4 GiB (applies to the current 64 Mbps patch)

The 32-bit `mdat` size wraps, so the `moov` gets written at `0x18 + (size mod 2^32)`. That is **inside the clip's own video data**, overwriting a stretch of it. The `stco` offsets past 4 GiB are wrapped too.

Result: a broken clip that also has part of its data destroyed. Other files and the filesystem should be unaffected.

At 64 Mbps this starts after ≈ 8 min 44 s, so **the 8-minute cap matters** for long takes.

### What true > 4 GB files (`co64`) would require — all new code

1. Widen the two 32-bit counters (`writer+0x39c` mdat payload, `+0x3a0` running offset). Updated in ~8 functions (`FUN_900fcd08`, `FUN_900fcf72`, `FUN_901261aa`, `FUN_900fcdec`, `FUN_900fcf00`, `FUN_900fd1c6`, `FUN_900fe8f0`, `FUN_900fe97a`). `+0x3a4`/`+0x3a8` are in use, so they can't be widened in place: this is a context-layout change.
2. `mdat` header → 64-bit `largesize` form (16 bytes). Only 8 bytes are reserved at `0x18` (data starts at `0x20`), so either reserve 8 more bytes at file creation (`wide` placeholder, which doesn't exist in this firmware) and shift the initial offset, or change the file layout.
3. `stco` → `co64`: new fourcc, 8-byte entries, the entry-append code, the in-RAM index array capacity, and the `moov` size math (`FUN_900fdeba`, plus the audio-side `FUN_900fd994`).
4. The finalize seek must become 64-bit (wrapper + seek impl), **or** finalize must be reordered to append the `moov` *before* patching the `mdat` header (that one seek is at `0x18`, which is fine).
5. In-camera playback/browse: the MOV parser (`FUN_900fd260` etc.) is 32-bit. Such files would likely not play in-camera; robustness against `largesize`/`co64` is unverified.
6. Needs free space in B for the new code, plus testing on the camera (a mistake shows up as crashed or broken recordings).

**Verdict:** *possible in principle* (exFAT and the write cache aren't blockers), but it's a multi-function new-code project touching the live recording path. **Not feasible as a safe, small patch.** Automatic 4 GB file splitting would also be new code, in the record state machine, and likely at least as big.

**Recommendation:** the 8-minute HQ cap (data only, 7 × 4 bytes in the length table).

**Optional zero-risk verification:** record a short clip on *stock* firmware and inspect its atom layout read-only (expected: `ftyp` @0, `mdat` header @`0x18`, data @`0x20`, `moov` at the end with `stco`).

---

## 2026-11-30: co64 preparation (read-only deep dive, no files changed except this log)

Scratch: `tmp/deep.py` (one-session pyghidra dumper: decomp + disassembly + callers/callees + range refs), queries `tmp/q-deep1..15.json`, outputs `tmp/deep1..15/`, `tmp/fsserver.dis`, `tmp/movinspect.py` (read-only atom walker), `tmp/ghidra-report-fourcc/`.

### Stock clip from the user's camera (ground truth)
`DVC_3936.MOV`, 1080p50 HQ, stock fw, stopped at the 10 min table limit (no split, as predicted). 2 638 035 294 B.
- `ftyp` @0, 24 B: major `qt  `, minor `20070900`, compat `qt  `,`niko`.
- `mdat` header @`0x18` (8 B, 32-bit size `0x9d36f9c0`), data @`0x20` (first `stco` entry = `0x20`).
- `moov` directly after `mdat`, to EOF. One trak only (video; no audio trak, mic presumably off). `stco` 1251 entries, `stsc` 24 samples/chunk, `stsz` 30003 samples, `ctts`, `stss`.
- `udta/NCDT` = `NCHD` + `NCTG` (tags) + `NCTH` (thumbnail JPEG) + `NCVW` (112 KB preview JPEG) + `NCDB`. No private frame index.
- Bitrate: 2 637 625 792 B / 600.06 s = **35.2 Mbps** = the table's HQ average. Confirms the table is what the encoder uses.

### NEW: the write cache flush is 32-bit (worse failure mode for > 4 GiB)
`FUN_900f9374` (cache block → disk, called by the writer task `FUN_900f9248`): `mla r1, blk, blksize, start` (**32-bit**), then `FUN_90126322(fd, off32, SEEK_SET)` → `FUN_9013d09e` → `FUN_9024ffd4` (shim: passes `hi = 0`) → FS seek. The cache itself keeps a 64-bit position (`obj[0..1]`, 64-bit divide for the block index), but every flush seeks to `pos mod 2^32`.
**Consequence for the current 64 Mbps patch:** data past 4 GiB is written over the *start of the same file* (ftyp + first minutes), and then the moov lands at `0x18 + wrapped size`. The file never grows past 4 GiB; the clip is destroyed, the filesystem stays consistent. The 8-minute cap (or co64 below) is mandatory before long HQ takes.

### The filesystem stack below the camera's wrappers is fully 64-bit
- Requests are messages (0xa0 B) to an FS task: `FUN_901ad192` read (0x80), `FUN_901ad1ba` write (0x100), `FUN_901ad234` **seek64** (0x400: fd, `r2:r3` = int64 offset, `[sp]` whence, `[sp+4]` int64* newpos; returns non-zero on success). Server loop (unanalysed by Ghidra) at `0x901aca02..` dispatches by bit: 0x400 → `0x9007f360` with `ldrd r2,r3,[req,#0x40]`.
- `0x9007f360` → `FUN_902989e8` → `FUN_902988cc(..., large=1)`: large-file mode, limit `0x200_0000_0000` (2 TiB). (`FUN_902989a0` is the 4 GiB-limited variant; not on the camera's path.)
- File object: size `+0x30/34`, position `+0x38/3c`, internal position `+0x40/44`, all 64-bit; write impl `FUN_902972f0` computes sectors from 64-bit positions.
- exFAT entry set writer `FUN_90290730`: stream extension `0xC0` gets **`ValidDataLength` (+8) and `DataLength` (+0x18) as full 8 bytes** from file `+0x30..+0x37`; FirstCluster from `+0x48`; NoFatChain flag set when contiguous. Volume type byte `vol+0x3d == 4` = exFAT (`DAT_90298bb8 + vol*0x88`).
- Close `FUN_9029867c`: for non-exFAT writes only the low 32 bits into the FAT 8.3 entry. **No 4 GiB guard was found for FAT32** → on an SDHC/FAT32 card a > 4 GiB file would corrupt the FS (truncated size, lost clusters). Any longer-clip patch must keep the stock-safe limit on FAT32.

### Seeks in the MOV writer (complete)
`FUN_9012635c` (32-bit wrapper, rejects hi≠0) → `FUN_900f918a` (cache seek, `strd off, #0` → hi forced 0). Only three callers: file creation `FUN_900fe874` (seek `0x20`), `FUN_900fe7c0` (seek `0x18`, mdat header), `FUN_900fd3d2` (seek `0x18 + be32(writer+0x1d)`, moov). **No seeks during recording** → at finalize the cache position = end of data `E`.

### Writer struct facts used by the design
- File head image in the struct: `+0x05` ftyp (24 B, built by `FUN_900fe892`), `+0x1d` mdat header `{be32 size, 'mdat'}`; i.e. `+0x05..+0x24` mirrors file bytes `0x00..0x1f`.
- Atom headers are kept big-endian in the struct; parent sizes (`stbl`, `minf`, `mdia`, `trak`, `moov`) are **summed from the children's stored headers** at finalize → changing the `stco` header propagates automatically.
- Video `stco`: header `+0x1fc` (12 B) + count `+0x208` + array ptr `+0x20c` (array of BE u32 = running offset `writer+0x3a0` at chunk time, wraps). Audio `stco`: `+0x378` / `+0x384` / `+0x388`. Same layout.
- Header build sites: video `0x900fe0d6`, audio `0x900fdb5c` (`bl FUN_9016f982` = memcpy(dst=hdr, sp, 12)).
- Emit sites in `FUN_900fd3d2`: video `0x900fd6b8 movs r3,#0` / `0x900fd6ba bl FUN_90126332(h, arr, size-16, 0)`; audio `0x900fd946` / `0x900fd948`; `r6` = header pointer at both.
- Fixed array capacities inside the 0x3ed800-byte struct (`FUN_900fe97a`): sample table 108 000 entries (= 30 min at 60p), `ctts` 216 000 u32, video chunk offsets 18 000, audio chunk offsets 16 891 → raising HQ limits up to 29:59 fits the existing arrays (Normal quality already uses up to 29:59).

### In-camera reader (playback / thumbnails)
- Only the writer module uses MOV fourccs; the reader `FUN_900fc81e` (+ helpers `0x900fb440..0x900fc81e`, 32-bit stream API `FUN_90125ce2`/`FUN_90125e18`) compares *negated* constants (`ftyp`/`mdat`/`moov`), so plain fourcc scans miss it.
- `FUN_900fc664` (ftyp check) reads major, minor, compat1, compat2 and **requires compat2 == `niko`**, else error 6. `FUN_900fc57a` caps the moov read at `0x3ef704` B.
- `FUN_900fd260` (udta in-place updater) walks top-level atoms; unknown type → error 6, size 0 handled; no endless loop on a largesize header.

### Code cave
- `0x90274cf8..0x90278000`: 13 064 zero bytes = alignment padding before the 16 KB-aligned L1 page table at `0x90278000` (TTBR set in the reset path, `mcr p15,0,r0,c2,c0,0` at `0x9027321c`).
- L1 table: VA `0x90000000-0x91ffffff` = section, identity, cached, **XN=0, AP=privileged RO** → executable, never written at runtime. Same 1 MB section as live code (`0x902xxxxx`).
- No references into the gap (Ghidra refs = 0; the 5 raw "pointer" hits are Thumb instruction bytes). Proposed use: `0x90275000..0x90278000` (12 KB, 0x308 B margin after the preceding pointer table).
- Other zero runs (`0x9032c4bc` 47 KB etc.) sit inside data blobs → not used.

### co64 design v1 (NOT built, awaiting go)
Goal: clips < 4 GiB byte-identical to stock; clips ≥ 4 GiB valid QuickTime on exFAT; FAT32 stays capped.
- **Large-file head** (only when `E ≥ 2^32`): bytes `0x00..0x1f` = `00000010 'ftyp' 'qt  ' 20070900` + `00000001 'mdat' be64(E-0x10)`. Data stays at `0x20`, so chunk-offset values are unchanged. Side effect: the camera's reader rejects it at the ftyp/`niko` check (error 6, same path as any foreign MOV); a > 4 GiB file can't be read with its 32-bit reader anyway.
- **co64 per track** iff its u32 offset array has a descent (exactly ⇔ some true offset ≥ 2^32, since offsets are monotonic with gaps ≪ 4 GiB). Expansion: `hi += (v < prev)`.
- Patch points (all `bl`/small rewrites into the cave):
  1. `0x900f9380..0x900f9391` (18 B) → `mov r0,r5; mov r1,r4; bl flush_seek64; nop×5`. `flush_seek64` = `umull` idx·bs + start → `FUN_901ad234(fd, off64, SEEK_SET, &res)`.
  2. `0x900fe7c0` → `b.w mdat_hdr`: `E = cache_tell64(h)`; if `E < 2^32` replay the 2 overwritten instructions and branch back to `0x900fe7c4` (stock path); else build the 32-byte large head in `writer+0x05`, seek 0, write 32 B.
  3. `0x900fd3ea bl FUN_9012635c` → `bl moov_seek`: if `writer+0x15` holds `{1,'mdat'}` → `cache_seek64(h, 0x10 + be64(writer+0x1d))`, else tail-call the stock wrapper. (`r4` = writer, callee-saved.)
  4. `0x900fe0d6`, `0x900fdb5c` → `bl offs_hdr` (memcpy, then if descent: size = n·8+16, fourcc `co64`).
  5. `0x900fd6b8`/`0x900fd946` `movs r3,#0` → `mov r3,r6`; `0x900fd6ba`/`0x900fd948` → `bl offs_emit` (co64: expand entries in a stack buffer and write in batches; else tail-call `FUN_90126332(h, arr, len, 0)`).
  6. Clip length: `FUN_90111936` / per-card loop in `FUN_901119b4` (`param+0x24` = destination slot; per-card free space at `+8` and `+0x10`) → exFAT destination: up to 29:59; FAT32: stock-safe (≤ 8 min for the 64 Mbps HQ modes). **Open:** slot → FS volume → `vol+0x3d` mapping.
- New cave helpers: `cache_tell64`, `cache_seek64` (clones of `FUN_900f918a` logic incl. lock `FUN_90126448`/`FUN_90126458`, slot lookup `FUN_900f8fb8`, flush `FUN_900f92cc`, error byte `+0x24`). Estimated 0.5–1 KB Thumb-2.
- Tooling available: `llvm-mc` (thumb target), `llvm-objcopy`, `llvm-objdump`, capstone; `nkfw.py build` already supports arbitrary B byte changes with orig-byte checks.

### Open items before implementation
1. Destination slot → FS volume index → `vol+0x3d` (FAT32 guard).
2. Confirm nothing else reads `writer+0x05..+0x24` after `FUN_900fe7c0` (only `FUN_900fd3d2` known).
3. In-camera delete of a > 4 GiB file (FS core looks 64-bit; verify or test + `fsck.exfat -n`).
4. USB/PTP transfer: 32-bit offsets/sizes (`FUN_901c2fe2`) → big files via card reader only.
5. Camera behaviour on reader error 6 for a movie (expected: error icon / no thumbnail, as for foreign MOVs) → test.

## 2026-11-30: 64 Mbps patch on the camera + FAT32 guard (open item 1 resolved)

### Field result
- User flashed `fw/out/d7200-0104-hq64mbps/D7200_0104.bin` (sha256 `1299ab8a…d250`): **works, no issues reported**.
- Test clip `DVC_3938.MOV` (1080p50 HQ, 41.28 s, 310 706 839 B), measured read-only with ffprobe packet sizes:
  - H.264 High@L4.2, video track only (no audio track, as in `DVC_3936`).
  - Average **60.2 Mbps** (= table avg 60). Highest 1 s window 69.6 Mbps, 5 s 64.6, 10 s 62.9 Mbps.
  - The 70–80 Mbps the user saw in VLC are these 1 s peaks around keyframes. The long-term average stays at 60.
- Card: SanDisk Ultra SDXC 256 GB (238 GiB), exFAT, KDiskMark sequential write about 28.4 MB/s, i.e. 3.5× what 64 Mbps needs (8.2 MB/s).

### Slot → drive name → FS volume → FS type
- **Per-slot device table** at `0x902cccd8`, 0x28-byte records. `FUN_90129e30(slot)` returns the name:
  - slot 0 → `"A:"` (`0x910baea9`, flags 0x1)
  - slot 1 → `"B:"` (`0x910baeac`, flags 0x101)
- **Mount**:
  - `0x9012a2f4` loops over slots by the mode byte at `[0x1012b830+4]`: 0 → slot 0, 1 → slot 1, 4 → both.
  - For each slot it calls `FUN_90129e5a(slot)`, which sends FS attach request 0x4 = `FUN_901ad0f2(name, dev, ops)`.
  - That reaches FS core attach `FUN_9028b9e0`, which gives the name to the first free (or same-name) volume via strcpy to `vol+0xc`.
  - So **volume index depends on attach order and is not the slot**: look the volume up by name, as `FUN_90294e80(name)` does.
- **FS volume table** at `0x103ffee0`: exactly 2 × 0x88 bytes. FS init clears 0x110 bytes; a literal points at the table end, `0x103ffff0`.
  - `+0xc`: name (`"A:"` / `"B:"`; the path splitter `0x90294ed0` keeps the `:`).
  - `+0x38`: state. Mount `FUN_9028ac84` sets 1 = mounted; unmount `FUN_9028c790` clears it.
  - `+0x3d`: FS type. **1 FAT12, 2 FAT16, 3 FAT32, 4 exFAT** (stores at `0x9028b464`, `0x9028b474`, `0x9028b5e4`, `0x9028bce4`).
- **Movie side**:
  - `FUN_90111b84` (10 callers, all in the movie module `0x9011xxxx`) fills per-card free bytes for the clip-limit struct.
  - Its loop counter `r6` = slot 0, 1. Per slot: `FUN_9014ee6a(slot, info)`; if state 1, free bytes = `FUN_901b4024(info, 0)`. The call is `bl` at `0x90111c1c`, after `movs r1,#0` at `0x90111c18`. **`r6` == slot at that call.**
  - The result goes to `+0` / `+8` of the struct it's given. Callers pass `struct+8`, so it becomes the clip-limit struct's `+8` / `+0x10`, used by:
    - `FUN_901119b4`: clip limit = min(table, card time)
    - `FUN_901137ea`: menu remaining time
    - recording start, which copies the destination card's free space into the recording context
- **Same slot numbering**: `FUN_9014ee6a(slot)` uses media handle `0x100a4610[slot]`; mount uses device table `[slot]`. Both count 0 = first slot.
  - Not proven byte-for-byte: the writer of the handle array wasn't traced.
  - Confidence **high**. Test with mixed cards: FAT32 in one slot, exFAT in the other.

### FAT32 guard design (replaces design v1 item 6)
- **Patch**: `0x90111c18` `movs r1,#0` (`0021`) → `mov r1,r6` (`3146`); `0x90111c1c` `bl FUN_901b4024` → `bl movie_free_guard`.
- **Cave `movie_free_guard(info, slot)`**: `r = FUN_901b4024(info, 0)`; unless the volume named `devtab[slot].name` has `+0x38 == 1` and `+0x3d == 4`, set `r = min(r, CAP)`. Returns u64 in r0:r1 and preserves r4–r11.
- **Fail-safe**: unknown name, unmounted volume or a race → cap.
- **Reading the FS table from the movie task**: done without the FS lock. The fields change only at mount/unmount, and a stale read errs toward the cap.
- **Mode-exact**: card time = (CAP − 4 MiB) / (max_bps/8 + 512 + audio B/s) − 2 s (`FUN_90088ff8`), so every mode gets its own 4 GiB-safe limit. The remaining-time display shows the cap too.
- **CAP = `0xF0000000` (3.75 GiB)**:
  - 64 Mbps HQ: 488 s (8:08) with LPCM audio, 500 s (8:20) without.
  - Real file at the measured 60.2 Mbps ≈ 3.8 GB; at a sustained 64 Mbps ≈ 4.0 GB. Both are under 4 GiB (4.29 GB).
- **No stock mode gets shorter on FAT32.** The largest stock clip, 24 Mbps × 20 min ≈ 3.8 GB, gives a card time of 1258 s > 1200 s.
- **Without co64**, the same hook with the type check skipped would be a mode-exact replacement for the 8-minute table edit. It needs cave code, though, so the data-only table edit stays the interim choice.

## 2026-11-30: co64 step 2, cave code + build tooling (built as a spec only, no package)

### Files
- `tools/cave/d7200_0104_co64.S`: Thumb-2 source. It holds the 9 patch sites (SITE lines carry the address, length, expected orig bytes, the enclosing stock function, and why) and the cave routines `flush_seek64`, `cache_obj`, `cache_tell64`, `cache_seek64`, `mdat_hdr`, `moov_seek`, `offs_hdr`, `offs_emit` and `movie_free_guard`.
- `tools/cave/mkspec.py`: assembles, checks, writes the listing `tmp/cave-build/co64.lst` and the spec. `--check-only` runs the checks without writing anything.
- `tools/patches/D7200_0104_hq64_co64.json`: the HQ64 changes (unchanged), plus 10 co64 changes: 9 sites and the cave. **No clip-length table change**: the cap8 table edit is not included, so the stock HQ limits stay (10 min for 1080p 59.94/50, 20 min for the other 1080p and 720p HQ modes). FAT32 safety comes from the guard.

### No linker needed
`ld.lld` isn't installed. The source uses one `.text` section that stands for the whole B block (offset = B offset, `.org` to each site, then the cave). Firmware functions are `.set` relative to the section start, so `llvm-mc` resolves every `bl`/`b.w` itself: the object has **0 relocations**. `llvm-objcopy -O binary` gives a flat image, and mkspec takes only the site and cave ranges from it.

### Result
- Cave code: `0x90275000..0x9027532e`, **814 B of 12 288 (6.6 %)**.
- The stock bytes there are all zero. Overflowing the cave is an assembler error (`.org CAVE_HI`).

### mkspec checks, all PASS
- B from `fw/orig` equals the B in `fw/dec`.
- 12 firmware functions are each confirmed by a stock `bl`/`b.w` "witness".
- Each site's address, length and orig bytes match the firmware.
- 497 stock branches were swept in the sites' functions: none lands inside a patched range, and none targets a site start.
- All new code decodes completely.
- Branch targets are only cave instruction starts, the confirmed firmware functions, or `MDAT_RESUME` (= end of the mdat site).
- No literal loads, `blx`, or computed jumps.
- Every site target is a `.thumb_func` with the Thumb bit set.
- `replay_mdat` equals the 4 replaced bytes.
- Negative tests: 8 deliberate breakages are each caught (wrong orig, bad `bl` target, literal pool, overlong site, cave overflow, `blx`, wrong replay, wrong witness).

### Dry run (in memory, nothing written)
- `nkfw.build(fw/orig/D7200_0104.bin, spec)`: all gates PASS. A and `_wma` are byte-identical. 853 bytes and the B CRC (`c8cc` → `77d7`) differ.
- Would-be sha256 `5ceb5d4f924a39a08f30cb65e65671c93907feaea31c1a8528c124a4d4316a82`.
- `nkfw.py selftest`: ALL PASS (the new spec is SKIPped at gate 5, since it has no `expected_sha256`).

### Implementation choices on top of design v1
- **`mdat_hdr` seek 0:** uses the stock 32-bit wrapper (offset 0 fits).
- **`cache_tell64`:** if the lookup fails, it returns 0 → stock path.
- **`offs_emit`:** writes in batches of 32 entries from the stack. That's 296 B of stack extra over the stock call, which itself only goes through the cache write.
- **Entry loads:** `offs_hdr`/`offs_emit` read entries byte by byte, so they work at any alignment.
- **`movie_free_guard`:** gets the drive name from `FUN_90129e30(slot)` and inlines the 2-volume name compare. It does not call FS-core `FUN_90294e80`, which is ARM code.
- **Instructions:** `umull`, `clz`, `rev`, `ldrd`/`strd`, `movw`/`movt` and IT, all base Thumb-2 (ARMv7). Not checked whether stock code itself uses `clz`/`rev`/`umull`.

### New read-only finding: the udta in-place updater
- `FUN_900fd260` is reached only via `FUN_90253dfc` ← `FUN_900eef8c` ← `FUN_900eee90`.
- `FUN_900eef8c` opens a path taken from a RAM buffer (`0x1038ae00`), with parameters from `0x100bd920+0xc..0x14`, so it is request-driven.
- Not traced: whether it runs automatically after recording. On a > 4 GiB file it should stop with error 6 at the atom walk.
- Camera test: after a > 4 GiB clip, there should be no error message, and the file should be intact under ffprobe/movinspect.

### Still open
- Design open item 2 (nothing else reads `writer+0x05..+0x24` after `FUN_900fe7c0`).
- Open items 3–5 from the co64 list.
- Camera test of everything.
- Scratch tool: `tmp/thumbdis.py` (renamed from `tmp/dis.py`, which shadowed Python's stdlib `dis` and broke `tmp/deep.py`).

## 2026-11-30: menu titles " :3" (English + German), built, not flashed

### UI string storage (read-only analysis)
- **Pointer arrays** at B+`0xb05878`, 36 languages each, registered at init by `0x901a8da6` into RAM `0x101b6bf0`:
  - tables `0xb05878`
  - texts `0xb05908`
  - attrs `0xb05998`
- **Per-language layout:** a u32 offset table (2014 entries = 2013 strings + end), then UTF-16LE text with **no NULs** (length = next offset − offset), then a 2014-byte attribute array.
- **No room to grow in place:** the languages are packed back to back up to the pointer arrays.
- **Language index:** 0 Japanese, 1 English, 2 German, 3 French, ... 34 Arabic, 35 Persian.
- **Getter** `FUN_90130304(lang, id, &ptr, &len)`:
  - Clamps `id` via `FUN_90130028`, returns a pointer into ROM and a byte length.
  - Callers: `FUN_90114dd0` (text-draw descriptor builder) and `0x90114cac`.
  - Only the `0x90130xxx` module reads the string globals.
- **Menu-title IDs:** 267 PLAYBACK, 493 CUSTOM SETTING, 701 SETUP, 820 RETOUCH, 836 RECENT SETTINGS, 837 MY MENU, 1385 PHOTO SHOOTING, 1386 MOVIE SHOOTING.
- **Space for all 36 languages:** title + " :3" in every language would need ~10.3 KB. It fits in the cave next to co64, but the owner chose English + German only.

### Build
- **Source:** `tools/cave/d7200_0104_titles.S`. Strings generated from the firmware by `tmp/gen_titles.py`.
- **Hook:** `pop.w {r0-r8,pc}` at `0x9013033c` becomes `b.w title_hook`. The hook does a (id, lang) table lookup, replaces `*ptr`/`*len`, then the same `pop`.
- **Cave use:** `0x90277000..0x902772c0` (704 B). Combinable with co64 (`0x90275000..0x9027532e`).
- **`mkspec.py` generalised:**
  - optional `cave_data` region, with an `adr` target check
  - `MDAT_RESUME` check only if the symbol exists
  - spec name and notes from `@ spec-name:` / `@ spec-notes:` lines
  - the co64 spec regenerates byte-identically
- **Spec:** `tools/patches/D7200_0104_hq64_titles.json` (HQ64 + titles).
- **Output:** `fw/out/d7200-0104-hq64-titles/` (sha256 `ac93c798…34c4`), with `diff-report.md` and `README.md`.
- **Checks:** all gates and `selftest` PASS. Compared with the flashed HQ64: 407 B differ (site 4, cave 401, CRC 2). All 16 strings equal stock + " :3".
- **Open:** not traced whether the title bar fetches through this getter (confidence about 75 %). The same IDs may also appear outside the title bar.

---

## 2026-11-30: 8-minute-cap build (HQ64 + cap), built, not flashed

- **Spec:** `tools/patches/D7200_0104_hq64_cap8.json` = the 7 HQ64 changes (copied unchanged) + the 7 HQ slots of the clip-length table (B+`0x2ddd98`, step 8) set to `480000` ms (`00530700`). Orig bytes: `c0270900` (slots 0, 2) / `804f1200` (slots 4–12).
- **Output:** `fw/out/d7200-0104-hq64-cap8/D7200_0104.bin`, SHA256 `3f28b35f…2816`, B CRC `c22d`. It has `diff-report.md` and `README.md` (confidence + test plan).
- **Gates:**
  - selftest ALL PASS
  - every build check passed
  - 69 bytes differ from stock
- **Compared with the flashed HQ64 build:** exactly 21 table bytes + 2 CRC bytes differ, so the 64 Mbps part is byte-identical.
- **Independent byte scan:** exactly 1 pointer into the table (the literal at `0x90111d9c`) and no MOVW/MOVT pair. This agrees with Ghidra.
- **Margin:** worst case per the firmware formula is (8 000 000 + 512 + 192 000 B/s) × 480 s = 3.93 GB, 8.4 % under 4 GiB. Break-even is a 70.0 Mbps video average over the full 8 min; the measured worst 1 s window is 69.6 Mbps and the worst 10 s window is 62.9 Mbps.
- **Status:** ready for human review. Camera test: the display shows 8 min in HQ, the camera stops by itself at 8:00, and the file is < 4 GiB and plays.

## 2026-11-30: every recording-length limit (read-only deep dive)

### Correction: stock already stops cleanly just under 4 GiB (the "4 GiB trap" was wrong)
- **Live recording:** `FUN_90253fc8` builds the writer config. `config[7]` = **min(destination free bytes (u64 `req+8`), `0xFBFFFFFF`)** (`mvn r6,#0x4000000` at `0x90253ffc` / `0x90254010`). It becomes `writer+0x398`.
- **Every append checks it** (`FUN_9016faa2`, called by live video `FUN_901261aa`, audio `FUN_900fcd08`, edit `FUN_900fcf72`, `FUN_900fcf00`, `FUN_900fcdec`). It returns 1 ("full") if `writer+0x3a0` (u32 estimate of the final file size: data + headers + index growth) + the next write > the limit. A byte scan for `#0x398` loads and stores finds no other reader.
- **Live recorder reaction:** `0x900fafd4` `cmp r0,#1` → `0x900faff8` posts event `0xa`, a clean stop separate from I/O error 5. This is also the card-full mechanism.
- **Camera-confirmed** (HQ64 firmware, 1080p50 HQ, max-noise scene): `DVC_3942.MOV` = **4 227 856 949 B** (`0xFBFFFA35`, 1 482 B under the cap), 562.46 s (9:22), valid `moov` (28 123 samples, 1 172 chunks), 60.1 Mbps average. So the 32-bit flush wrap never happens in stock.
  - The 8-minute cap build (`d7200-0104-hq64-cap8`) is not needed for safety.
  - The "keep HQ takes under 8 min" advice was unnecessary.
- **In-camera edit/trim path:** `0x9016ecb0` uses min(free, `0xFFFFFFFF`) (`umull` + clamp) → `FUN_902547b6` → ctx `0x100bda14+0x14` → `FUN_90253a82(.., limit)`.
- **Record path:** `FUN_9008a0e6` opens the movie by the path at `0x1038bac0` (`FUN_9024ff1c` → FS open, debug string `## Path = %s`), then `FUN_9008a3c4` builds the request (`req+8` = free u64 from ctx `0x1038baa8`), then `FUN_902533f6` → `FUN_90253fc8`.

### Per-clip index arrays (writer struct `0x3ed800` B, `FUN_900fe97a`); **no bounds checks** in `FUN_9016fdca` / `FUN_900fca18` / `FUN_9016face`

| Struct ptr | Atom | Capacity | Grows |
|---|---|---|---|
| `+0x1f8` | video `stsz` | 108 000 u32 | 1 per frame (**binding**) |
| `+0x220` | video `ctts` | 108 000 × 8 B | ≤ 1 per frame (0.67 measured) |
| `+0x1cc` | video `stts` | 108 000 × 8 B | per duration change (1) |
| `+0x234` | video `stss` | 18 000 | 1 per keyframe (GOP 24 at 50p) |
| `+0x20c` | video `stco` | 18 000 | 1 per chunk (24 frames at 50p) |
| `+0x1e0` | video `stsc` | 3 × 12 B | per frames-per-chunk change (2) |
| `+0x388` / `+0x35c` | audio `stco` / `stsc` | 16 891 each | ~1 per chunk |
| `+0x348` / `+0x374` | audio `stts` / `stsz` | 84 459 | few / unused (LPCM constant size) |

**Hard per-clip limit = 108 000 video frames** (overflow corrupts the next array silently):
- 59.94p: 30:01, which is why Nikon uses 29:59
- 50p: 36:00
- 29.97p: 60:03
- 25p: 72:00
- 23.976p: 75:04

**Other limits, none binding:**
- the clip-length table (u32 ms)
- durations (u32 at timescale 50 000 / 60 000 → 19.9 h)
- the reader's moov cap `0x3ef704` (moov ~1.5 MB at 108 000 frames)
- not checked: the remaining-time display above 59:59

Measured on DVC_3941 (30.66 s) / DVC_3942: 24 frames per chunk, 1 keyframe per chunk, `ctts` 0.67 entries per frame, `stts` 1, `stsc` 2.

## 2026-11-30: co64 v2 + long HQ clips + titles, combined build (not flashed)

### Source changes (`tools/cave/d7200_0104_co64.S`, owner's go: "do 1 and 2")
- **Size limit on exFAT:**
  - **Site `limit`** `0x90254010` (`mvn r1,#0x4000000` → `bl big_limit`). When free > `0xFBFFFFFF`, `free_hi != 0`, the movie path at `0x1038bac0` starts with `<letter>:`, and the volume of that exact name is mounted (`+0x38 == 1`) and exFAT (`+0x3d == 4`): limit = `0xFC000000 | (free >> 22)` (tagged, 4 MiB units). Otherwise: stock cap.
  - **Site `sizechk`** `0x9016faa2` (`cbz; ldr.w r2,[r0,#0x398]` → `b.w size_check`; `resume_sizechk` = `0x9016faa8`). For a tagged limit (≥ `0xFC000000`, ≠ `0xFFFFFFFF`): estimate = 64-bit cache position + u32(`+0x3a0` − `+0x39c`) + n. It is full if that is above `(limit & 0x3FFFFFF) << 22`, and a failed cache lookup counts as full. Everything else goes to the stock code.
  - **Known corner:** an edit/trim with free exactly in `0xFC000000..0xFFFFFFFE` would read as tagged. That's harmless (the trim output ≤ its source).
- **HQ clip-length table** (7 data sites, B+`0x2ddd98`): 59.94p 29:59, 50p 35:50, 29.97p 59:50, 25p 71:50, 23.976p 74:50 (720p 59.94/50: 29:59 / 35:50). The `CLIPMS` macro refuses at assembly time anything above `FRAME_MAX` = 107 850 frames (negative-tested).
- **Cave:** co64 cave end is now `0x90277000` (1 002 B used at `0x90275000`). `MDAT_RESUME` was renamed `resume_mdat`.
- **`mkspec.py` changes:**
  - `DSITE` data sites: checked but not decoded
  - generic `resume_<site>` targets, checked to equal the site end
  - cave-overlap test is a real interval test
  - the titles spec regenerates byte-identically

### Specs and build
- **`tools/patches/D7200_0104_hq64_co64.json`:** HQ64 + co64 v2 (19 changes). Dry run: all gates PASS.
- **`tools/patches/D7200_0104_hq64_co64_titles.json`:** the co64 spec + titles (`mkspec.py --src titles.S --base-spec <co64 spec>`).
- **Output:** **`fw/out/d7200-0104-co64-titles/`**, SHA256 `ff13914247a523417861152bfcab103b10f109dc17f0509f543ef35660fd4b20`, with `diff-report.md` and `README.md` (test plan).
  - All gates and `selftest` PASS.
  - Compared with the flashed HQ64: 1 424 B differ (cave 1 338, sites/table 84, CRC 2).

### Emulator test (`tmp/emutest.py` + `tmp/ucshim.py`, ctypes over `libunicorn.so.2`; no Python bindings installed)
- **Setup:** loads the B block of the **built package**. Locks, FS seek64, cache write/flush, seek32 and card free bytes are stubbed; everything else is real code, including the stock code resumed into.
- **Result: 45/45 PASS:**
  - `big_limit` (9 cases: exFAT/FAT32/unmounted/B:/no drive/unknown drive/clamp)
  - `FUN_90253fc8` end to end (3)
  - `FUN_9016faa2` via the site (9: tagged fits / exact / +1 byte, wrapped counters, missing cache, stock full/fits, `0xFFFFFFFF`, NULL)
  - `movie_free_guard` (6)
  - `flush_seek64` (64-bit offset, whence)
  - `FUN_900fe7c0` via the site (large head written to struct + file, stock path, NULL)
  - `moov_seek` (64-bit seek, stock tail call)
  - `offs_hdr`/`offs_emit` (150 chunks across 4 and 8 GiB → exact 64-bit offsets in 5 batches; stco stays stock)
  - the title hook via the real `FUN_90130304` (EN/DE titles, a non-title, French, a clamped id)
- **Sanity check:** run against the HQ64+titles build (no co64 code), it crashes at `big_limit` as expected.

### Still open
- Camera test of `d7200-0104-co64-titles` (README order: short clip, long exFAT clip past 9:22, in-camera playback + delete + `fsck.exfat -n`, FAT32 card, mixed slots, titles).
- Open items 2–5 from the co64 list; the udta updater trigger; the remaining-time display above 59:59.
- Optional:
  - Normal-quality limits (same frame rule)
  - titles in more languages
  - auto-split at the frame limit (big new feature; needs free RAM for a second writer state or a buffered close/reopen)

## 2026-11-30: Normal-quality limits, pinning, housekeeping

- **Camera, owner report:** on `d7200-0104-co64-titles` the remaining time shows **71m50s at 25p HQ**, so the raised table is in effect. A 60p HQ take to 29:59 was in progress.
- **Full clip-length table** (one `DSITE cliplen`, 120 B, all 30 slots, High and Normal): every slot just under the 108 000-frame limit for its rate:
  - 59.94p: 29:59
  - 50p: 35:50
  - 29.97p: 59:50
  - 25p: 71:50
  - 23.976p: 74:50
  - Slots for modes the D7200 doesn't offer get the same rule.
  - The 7 HQ values are unchanged from the flashed build.
- **Build** `fw/out/d7200-0104-co64-titles-normal/` (SHA256 `120e0a2c5e6fdbb4b9c3857ff28406839e039467f8029b97e1ada641c74a2b48`): differs from the flashed `co64-titles` only in the table + CRC (62 B). All gates PASS; `tmp/emutest.py` 45/45 PASS.
- **Pinned specs** (`expected_sha256`; `selftest` gate 5 now rebuilds all 7 D7200 specs, ALL PASS): `hq64`, `hq64_cap8`, `hq64_titles`, `hq64_co64` (dry-run `e8eb2ebb…`), `hq64_co64_titles` (on camera), `hq64_co64_normal` (dry-run `4230f128…`), `hq64_co64_normal_titles`.
- **`mkspec.py`:** `--out` is required and it refuses to overwrite a pinned spec. Data sites are listed per u32.
- **Archive:** the on-camera co64 source is `tools/cave/archive/d7200_0104_co64_v2a.S` (sha256 `2717c965…`, as recorded in its spec).
- **Obsolete:** `fw/out/d7200-0104-hq64-cap8/` is marked obsolete in its README (stock already stops at the 4 GiB cap).
- **Deleted:** `hs_err_pid39207.log` (the old Ghidra JVM crash log).
- **Handover:** `notes/handover.md` rewritten for this state.

## 2026-11-30: co64 write fix + index layout (1.89× longer clips), two builds, not flashed

### Bug: broken co64 table on the flashed `co64-titles` (camera-confirmed)
- **Clip:** `DVC_3944.MOV`, 29:59 at 1080p59.94 HQ, no audio, 12.6 GiB. mpv/VLC refuse it.
  - The head (16 B `ftyp`, 64-bit `mdat`), `stsz`, `stsc`, `ctts` and `stss` are correct.
  - 3 584 of the 3 595 `co64` entries are junk; only the last 11 are right.
  - The data is intact: offsets rebuilt from `stsz`/`stsc` end exactly at `moov`, 3 728/3 728 sampled frames are valid NAL chains, and 124/124 sampled `stss` frames are IDR.
- **Cause:** `offs_emit` wrote 256 B batches (`CO64_BATCH` 32 × 8 B) from a stack buffer.
  - The copy into the write cache (`FUN_90126332` → `FUN_900f9058` → `FUN_900f92e6` → `FUN_9012640e` → `FUN_9013d058`) does `len ≤ 0xff` by CPU memcpy (`FUN_9015e390`), and anything larger with a DMA copy `FUN_902549f4`.
    - The DMA copy uses descriptor callback `0x902549d9`, ID `0x08040085`, start `FUN_901b3416`, waits on the event flag at `0x100bdac4`, and CPU-copies the tail under 32 B.
    - It does **no D-cache clean**.
  - MMU L1 at `0x90278000`: VA `0x10000000–0x11ffffff` is TEX=4 C=0 B=1 (inner write-back, where the stack lives). `0x12000000–0x4fffffff` is non-cacheable. So the DMA copy read stale RAM.
- **Evidence:**
  - The junk is batch-identical (113 batches collapse into 5 distinct snapshots).
  - The DMA routine's return addresses (`0x902549d9`, `0x90254a81`) appear inside it.
  - The 88 B last batch (CPU path) is correct.
  - Stock never hits this, because its big writes come from the uncached writer struct.
  - Clips under 4 GiB (`stco`, tail-called stock write) are unaffected.
- **Why the emulator missed it:** it stubs `FUN_90126332` with a synchronous copy.
- **Fix (v2b):** `CO64_BATCH` 16 (128 B, CPU path); the stack frame goes from 296 B to 168 B.
  - An assembler `.error` now refuses batch × 8 > 0xff.
  - `tmp/emutest.py` now FAILS any `offs_emit` write over 0xff B. Verified: the old `co64-titles-normal` fails it, v2b passes (47/47).
  - Source archived as `tools/cave/archive/d7200_0104_co64_v2b.S` (sha256 `cdfa1020…77c6`).

### Index layout (read-only dig for "use the 4 MB better")
- **`FUN_900fe97a` layout:** it memsets the 0x3ed800 B struct and sets every list pointer from 11 literals at `0x900fecb4..0x900fecdc`:
  - `b4` video `stss` (+0x234), `b8` video `stsd` (+0x1b8), `bc` misc (+0x410, then +0x418/+0x2e4/+0x318/[+0x318]+0xc at +0x40/+0x80/+0x94/+0xa4)
  - `c0` audio `stts` (+0x348), `c4` audio `stsc` (+0x35c), `c8` audio `stco` (+0x388), `cc` audio `stsz` (+0x374), `d0` audio `stsd` (+0x334)
  - `d4` video `stsc` (+0x1e0; video `stsz` +0x1f8 = `d4`+0x24), `d8` video `stco` (+0x20c), `dc` `ctts` (+0x220)
  - Video `stts` (+0x1cc) is fixed at `+0x858` (`add` immediate).
  - The struct size `0x3ed800` (literal `0x900fecb0`) is unchanged.
- **Nothing else assumes the layout:**
  - The 11 offsets occur only in that pool (aligned-word and `movw` scans of B).
  - Every writer-module store to the pointer slots is inside `FUN_900fe97a` (`0x900fee16..0x900feece`).
  - Other `str` hits at the same offsets (`0x900fc8b0` reader ctx, `0x90250f86`, `0x9025f46e…`, `0x90126a92`, `0x90251150`) are different structs.
  - The `108000` literal at `0x9013cdb0` sits in an unrelated value table (6000, 19800, 40500, 108000, 216000…). The `18000` `movw`s at `0x9021c17a…` are an ISO-style value table.
- **Growth per list** (no bounds checks anywhere):
  - **Video `stts`:** 1 entry. `FUN_9016fdca` adds an entry only when the duration changes; live `FUN_901261aa` passes `writer+0x3bc`, a per-writer constant.
  - **Audio `stts`:** 1 entry. `FUN_900fca18` likewise, with `writer+0x3c0`.
  - **Audio `stsz`:** no table on the PCM path. The live call at `0x900fafa0` (audio type 2) passes constant size 4, so `FUN_900fca18` only sets the `sample_size` field.
    - Types 1/3 (`0x900fafc4`, sizes array at buf+0x23fd8) would fill a table, one entry per packet. Nikon's 84 459 = 46.875/s × 1801.8 s fits 1024-sample compressed packets: shared code; the D7200 is LPCM only.
    - The type comes from a mailbox message (`[sp+0x48]` in the recorder at `0x900fadc0`), not traced.
  - **Audio `stco` / `stsc`:** every `FUN_900fcd08` call is one chunk. `FUN_9016fc48` adds an `stco` entry, plus an `stsc` entry when the samples per chunk change. Nikon's 16 891 = 9.375/s × 1801.8 s.
  - **Audio `stsd` (+0x334):** 0x67 or 0x34 B, written once by `FUN_900fcdec`.
  - **Video:** `stsz` 1 per frame, `ctts` ≤ 1 per frame, `stco`/`stss` budgeted at 1 per 6 frames as in stock (measured 1 per 24–30).
- **Mic on:** the owner confirmed the mic was off for all test clips, so the audio lists were empty there.
  - **Latent issue on the flashed build:** past 30:01 with the mic on (25p/29.97p/23.976p), the audio lists exceed their stock budget.
    - `stco` spills into the idle audio `stsz`, which is harmless.
    - `stsc` spills into audio `stco`, which is harmful only if `stsc` grows per chunk (unknown).
- **Reader:** `FUN_900fc57a` copies `moov` into its own buffer (ctx+0x244) and returns a clean error 6 above 0x3ef704 B. It doesn't use the writer layout.

### New layout (`tools/cave/d7200_0104_co64.S`, `DSITE layout`)
- **Capacities:**
  - video `stsz`/`ctts`: 204 000
  - video `stco`/`stss`: 34 000
  - video `stts`, audio `stts`: 512 entries each
  - audio `stsz`: 512 entries
  - audio `stco`/`stsc`: 85 500 (9 120 s at 9.375/s)
  - video `stsd` 10 000 B and the misc block unchanged
  - audio `stsd` + slack: 6 928 B
- **Limits:** `FRAME_MAX` 203 850 and `AUDIO_MS_MAX` 9 000 s, both enforced by `CLIPMS`.
- **Table:** 59.94p 56:40, 50p 67:50, 29.97p 113:20, 25p 135:50, 23.976p 141:40, all 30 slots (1.89× the flashed values).
- **Check:** `tmp/idx2/layouttest.py` runs `FUN_900fe97a` in unicorn (memset stubbed). Stock reproduces 108 000/18 000/16 891/84 459 and is short against the new targets (control). The new build has no overlaps, every list reaches its target, and the lists are zeroed.

### Builds (both: all `build` gates PASS, `selftest` ALL PASS, `emutest` 47/47; not pinned)

| Folder | SHA256 | What |
|---|---|---|
| `d7200-0104-co64b-titles-normal` | `9e66287d…225c` | `co64-titles-normal` + co64 write fix (7 package bytes differ) |
| `d7200-0104-long-titles` | `4253cf4b…b39b` | the above + new layout + 1.89× table (11 + 30 words + CRC) |

- **Specs:** `D7200_0104_hq64_co64b_normal(_titles).json`, `D7200_0104_hq64_co64b_long(_titles).json`.
- **Not rebuilt:** the HQ-only fix variant; `co64-titles-normal` supersedes it.
- **Open before long mic-on use:** a ~20 s mic-on clip. Expect audio `stsz` sample size 4 with no table, few `stts`/`stsc` entries, and ≤ 9.375 chunks/s.

## 2026-11-30: `long-titles` flashed, test 1 (mic on) passed

### Pinning (before the flash)
- All four co64b specs now carry `expected_sha256`: `co64b_normal` `0ac65571…` and `co64b_long` `24b3f4b2…` (dry runs, no titles), `co64b_normal_titles` `9e66287d…`, `co64b_long_titles` `4253cf4b…` (byte-identical to the `fw/out/` packages). `selftest` ALL PASS with 11 pinned specs, none skipped.

### Flash
- The owner flashed `d7200-0104-long-titles` (`4253cf4b…b39b`).
- **Owner-reported:** the movie screen shows `135m50s` at 25p, correctly laid out (README test 4, 25p). The clip plays back with sound.

### `DVC_3945.MOV` (read-only, `tmp/movinspect.py` + a short inline script)
- 36.72 s, 1080p25 HQ, mic on, 283 271 655 B (< 4 GiB, so `stco`, not `co64`).
- **Video:** 918 frames. `stts` 1 entry (918 × 1000 at timescale 25 000). `stsc` 2 entries (12 frames per chunk, last chunk 6). `stco` 77 entries, monotonic. `stss` 77 entries. Frame sizes 26 930..597 944 B.
- **Audio:** `sowt`, 48 kHz, 2 ch, 16-bit. `stts` 1 entry (1 762 560 × 1). `stsc` 2 entries (23 040 samples per chunk, last chunk 11 520). **`stsz`: sample_size 1, count 1 762 560, no table.** The moov stores PCM frames with size 1 (QuickTime sound convention); the writer's constant 4 is bytes per stereo frame. Either way the audio `stsz` list in the writer struct stays empty.
- **Audio chunk rate:** 77 chunks / 36.72 s = 2.1/s. A chunk is 0.48 s of audio, written with every 12-frame video chunk. At 25p that is 2.08/s; if the 12-frame cut holds at 50p/59.94p, 4.2/5.0 per s. All far under the 9.375/s the layout assumes (85 500 chunks).
- **Result:** both inferred audio assumptions of the long build (constant-size PCM path, chunk rate ≤ 9.375/s) are confirmed in a real file. Open item (f) is answered in practice; the code path is untraced.

### Bitrate (video stream, ffprobe)
| Clip | Mode | Video Mbps |
|---|---|---|
| `DVC_3941` | 50p | 61.1 |
| `DVC_3942` | 50p | 60.1 |
| `DVC_3943` | 25p | 60.3 |
| `DVC_3945` | 25p | 60.2 |
- The HQ64 encoder targets ~60 Mbps independent of frame rate; 25p gets about twice the bits per frame. Per-second sums aligned to 25 frames range 33..90 Mbit in `DVC_3945` (GOP/I-frame jitter). Overall with LPCM: 61.7 Mbps, about 27 GB/h, so a full 135:50 take is about 62 GB.

### Still open (README of `long-titles`)
- A clip > 4 GiB on exFAT: first camera proof of the v2b `co64` write fix.
- A mic-off clip past 30:01 at 59.94p (or past 72:00 at 25p): > 108 000 frames.
- A mic-on 25p clip past 31 min: sound in sync. `tmp/co64dump.py` assumes video-only data from `0x20`, so for mic-on clips it needs the audio track's tables too.
- In-camera playback of a short clip; FAT32 stop before 4 GiB.

## 2026-11-30: auto-split (3a) and bigger writer struct (3b), read-only dig

Scratch: `tmp/q-deep16..23.json`, `tmp/deep16..23/`, `tmp/litscan.py` (aligned-word literal scan of B).

### Recording start (`FUN_90112c28`, UI side)
1. Sets the clip limit (`FUN_901119b4`).
2. **Reserves the DCF file number** (`FUN_9014e380(…, 4, …)`; `FUN_90084a7e` wraps at file 9999 and folder 999). The handle is `local_c0`.
3. Takes six pieces from **memory class 0x12**, all tagged with that DCF handle: `FUN_901b3b7a(handle, 0x12, size)` for 40 MiB, 4 MiB, 35 MiB (sizes from the default table, see below), then 4 MiB, `0x96000` and `0x3000`. That's ≈ 83.6 MiB.
   - If any allocation returns 0, it returns 0 and recording doesn't start. Whether the earlier pieces are freed is not checked.
4. Stores pieces 1..3 as record buffers 1..3 (`0x9008915a`), sets the path (`thunk_FUN_9008a30e`), and kicks the record task.

### Record pipeline
- **Record task** (event handler `FUN_9008a1ce`, state at `0x100bdaa4`; events through `FUN_9023ad26(0x1038ba70, bit)`):
  - bit `0x1`: start → `FUN_9008a0e6` → FS open of the path at `0x1038bac0`, then `FUN_902533f6`.
  - bits `0x2`/`0x8`/`0x10`/`0x20`: stop request → `FUN_9008a01c` → `FUN_902534a0` (stop the stream, wait for event `0x802`). Bit `0x20` also sets `0x100bdaa4+0x14 = 1`.
  - bit `0x4`: close → `FUN_9008a35e` → `FUN_902534fc`: `FUN_900fcf00`, **finalize `FUN_900fe80c`** (mdat header + `moov`), flush/close the write cache `FUN_900f8fe4`, then `FUN_902532b8`.
- **Open (`FUN_902533f6`):**
  - `FUN_900f8e56(buf3, fh, 0x200000, 0x11)` sets up the write cache (17 × 2 MiB).
  - `FUN_900feee8(fh, buf2, …)` inits the writer (→ `FUN_900fe97a`).
  - `FUN_900fd034`, then `FUN_900f99dc(writer, …, buf1)` starts the stream pipeline.
- **Mux task `FUN_900fadc0`** (receives on `*0x100f0ba0`, replies on `*0x100f09b8`):
  - `0x103` start writer, `0x105` video frame (`FUN_900fb3b4` → `FUN_901261aa`), `0x106` audio (`FUN_900fcd08`), `0x104`/`0x107`–`0x10a` playback/edit.
  - An append returning 1 ("full") replies with event `0xa` (clean card-full/size stop), and the record side runs the normal stop and close.

### Buffer table (`0x1038ae20`, index → (addr, size); getter `FUN_902530ec`, setter `0x902530dc`, default sizes via `0x902530d2` from `0x90caaa7c`)

| Idx | Default | Use |
|---|---|---|
| 0 | `0x5800` | ? |
| 1 | `0x2800000` (40 MiB) | record stream buffer (`FUN_900f99dc`) |
| 2 | `0x400000` (4 MiB) | **record writer struct** (`0x3ed800` used, **0x12800 B = 74 KB slack**) |
| 3 | `0x2300000` (35 MiB) | record write cache |
| 4–6 | 81 MiB, 5 MiB, 4 MiB | `FUN_90254274` (playback/edit open, `FUN_9025358e`) |
| 7–9 | 66 MiB, 2 MiB, 1 MiB | ? |
| 10 | `0x400000` (4 MiB) | **edit/trim writer struct** (`FUN_9025404c` → `FUN_90253a82` → `FUN_900feee8(…, *param_1)`) |
| 11 | `0x2300000` | edit write cache (`FUN_900f8e56(param_1[1], …)`) |
| 12 | `0xe00000` (14 MiB) | edit, stored at `+0x3a` |

### Memory class 0x12 (allocator `FUN_901b3b30` → `FUN_90080976`; class table `0x101dd5ec` + class × 0x3c)
- **Registered at boot** in `0x900e71c8..0x900e74d4` (`0x901b3a2c(desc, class)` per class). Class 0x12: region **`0x15839000` B (344 MiB)**, block size = **2 × `FUN_900e7152(...)`**, bucket count 100, block-allocator type.
- **Block size:** `FUN_900e7152` returns a still-image size budget from the tables at `0x902f094c` / `0x902f0a6c` / `0x902f0b84`, + `0x3600`. Allocations are rounded up to whole blocks (`ceil(size / block)`).
  - **Corrected later the same day:** the block size is fixed at **`0x287400` (2.53 MiB), 136 blocks**, not "~1–44 MB depending on the photo settings". See "3b memory dig" below.
- Class 0x12 is the shared still/burst buffer: `0x9002213c…` uses `0x901b3c08(0x12, size)` (free-count query) for shot-capacity estimates.

### 3a: seamless auto-split, assessment (nothing built)
- **Nothing like it exists in stock.** Every stop ends the recording, and a new file needs a new start from `FUN_90112c28`.
- **One writer and one cache exist.** A split would have to run mid-stream: finalize A, flush/close A, then open B (FS open + cache + `FUN_900feee8`), while the encoder fills buffer 1.
  - At the 56:40 limit, `moov` is ~2–3 MB, so maybe 1–2 s. Buffers 1 + 3 hold roughly 9–10 s at ~7.7 MB/s, if they queue (not verified).
- **New code needed:**
  1. a trigger in the mux that holds frames instead of stopping
  2. the cut on a keyframe
  3. an audio cut aligned to video (audio chunks are 0.48 s, cut every 12 frames, not on keyframes)
  4. a new DCF reservation from the record side (`FUN_9014e380` today runs only in the UI start path)
  5. a handover of the six buffers, which are tagged with A's DCF handle
  6. UI elapsed/remaining bookkeeping
  7. error handling if B can't be opened (card full, folder 999 / file 9999)
- **Verdict:** possible in principle; high risk, large effort, can't be emulated. With `long-titles` limits, the payoff is mostly FAT32 cards. **Parked.**

### 3b: bigger writer struct, assessment (nothing built)
- **Needed changes:**
  1. Default sizes for **both** index 2 (record) and **index 10 (edit/trim)**. `FUN_900fe97a` memsets the whole struct, so growing only index 2 would make every in-camera trim overwrite memory.
  2. The struct size literal `0x3ed800` (`0x900fecb0`) and the 11 layout words.
  3. The clip-length table and the assembler guards.
- **Gain:** at 8 MiB, about 2× again: ~113 min at 59.94p, ~4.5 h at 25p (~51 GB at 60 Mbps).
- **Risk: medium** (lowered by the "3b memory dig" below).
  - If class 0x12 runs out, recording simply doesn't start, but only on the camera. The earlier pieces may leak until the mode changes (unchecked).
  - The reader's `moov` cap (`0x3ef704`) only matters for in-camera playback; files over 4 GiB are rejected anyway.
- **Alternative with no memory risk:** re-tune the budgets inside the existing 4 MiB using measured ratios (audio chunks 9.375/s budget vs 2.1/s measured at 25p; video chunks 1/6 vs 1/24–30). That's +10–20 %, once every frame rate has been measured mic-on and mic-off.
- **Not traced here:** who allocates buffers 4..12, the movie-mode block size, other class-0x12 users during recording, and the cleanup on allocation failure in `FUN_90112c28`. All four are answered in "3b memory dig" below.

## 2026-11-30: 3b memory dig (higher confidence), read-only

Scratch: `tmp/q-deep24..28.json`, `tmp/deep24..28/`, `tmp/csdis.py` (capstone Thumb disassembly with literal values), `tmp/basescan.py` (stores through a literal base), `tmp/c12scan.py` (every allocator call with a given class).

### Who allocates the writer structs (high confidence)
- `FUN_900feee8` (writer init → `FUN_900fe97a`) has **exactly two callers**: record `FUN_902533f6` (buffer 2) and edit/trim `FUN_90253a82` (buffer 10).
- **Buffers 1–3** are filled only by record start `FUN_90112c28` (setter wrapper `FUN_9008915a`, called only from there). Sizes come from the default table through `FUN_90089140` (slot 0/1/2 → index 1/2/3). They're class 0x12 with **no fallback**.
- **Buffers 4–12** are filled only by playback/edit entry `FUN_9016e02c` (← `FUN_90251594` ← `FUN_9023b872`):
  - A loop over 9 (slot, class) pairs from `0x90ce4810` (all class 0x12) takes each size from the default table through `0x90252af8` (slot 6 → index 10) and stores it with `FUN_90252afe`.
  - Each failed allocation **falls back to class 0**.
  - Then 6 more class-0x12 allocations follow, with **no null check**: `0x3f4800`, `0x9600`, 1 MiB, 512 KiB, 1 MiB, 4 MiB.
  - `FUN_902540cc` clears indices 4–12.
- **Buffers 13/14:** `FUN_900986e0` (5 MiB + 4 MiB + a fixed 4 MiB, class 0x12 with class-0 fallback). They feed a reader-side path (`FUN_90253daa`), not a writer.
- **Default table:** `0x90caaa7c` (B block, patchable data). The getter `0x902530d2` is its only reader (literal at `0x90253104`). Index 2 = `0x90caaa84`, index 10 = `0x90caaaa4`. Index 13 = 5 MiB, 14 = 4 MiB.
- **Sizes are dropped before the writer:** `FUN_9008a0e6` and `FUN_9025404c` pass only the addresses to the open functions. So the writer's only bound is the `0x3ed800` literal (one occurrence, `0x900fecb0`). The reader cap `0x3ef704` appears once too (`0x900fc65c`).
- The fixed 4 MiB 4th piece in `FUN_90112c28` (`puVar1+0x60`) is **not** the writer.

### Class 0x12 block size: fixed at 2.53 MiB (medium-high confidence)
- `FUN_900e71c8` (only caller: the boot init around `0x90143f58`) registers class 0x12 once:
  - `desc = {0x110, 0x15839000, 2 × FUN_900e7152(0x100af720), 100, base, type 1}`
- **The descriptor at `0x100af720`** comes from the RAM data image (RAM4_data, `0x100a1a80` ← `0x91164380`): `00 00 00 02 02 00 00 00 00 00 00 02`.
  - No code writes `0x100af720..0x100af72b`. I checked every literal near it (`0x100af6fc`, `0x100af700`, `0x100af706`, `0x100af640`) for stores and address calculations.
  - Not ruled out: a write through a computed pointer.
- **Result:** `FUN_900e7152` = `0x143a00` (T0[8] + T1 + T2 + `0x3600`), so a **block is `0x287400` (2.53 MiB)** and there are **136 blocks**. It doesn't depend on the photo settings.
- **Type-1 pool:**
  - Init: `0x900a3568`. Allocation: `0x900a369e`.
  - An allocation needs `n = ceil(size / block)` blocks in **one contiguous free run**, searched by run length up to bucket 100. **Anything over 100 blocks always fails.**
  - Free is `FUN_901b3bb4(ptr, class)`.

### Block budget

| User | Stock | Writer at 8 MiB |
|---|---|---|
| Record start (40 + 4 + 35 + 4 MiB + `0x96000` + `0x3000`) | 36 blocks | 38 |
| Playback/edit entry (buffers 4–12 + 6 extras) | 96 | 98 |
| Class 0x11 sub-pool, `FUN_900e99ca` (`0x926d000` = 146 MiB) | 58 | 58 |
| Buffers 13/14 user `FUN_900986e0` | 6 | 6 |
| Remote module, e.g. `0xafc800` (11 MiB) | 5 each | 5 each |

- **Class 0x11 sub-pool:** carved when live view starts (`FUN_901d0ec6`, if `param+0x30 == 1`; ← `FUN_901419e6`) and freed by `FUN_900e9a20` (← `FUN_901cf3b6`, `FUN_901d2da6`). Which live-view mode sets the flag isn't traced.
- **Worst known movie-mode combination:** sub-pool + record = 58 + 38 = **96 of 136**, so ~40 blocks (~100 MiB) are spare and 3b needs +2.
- **Playback + sub-pool** = 154 > 136, so stock can't run them together.
- **Remote module (`0x9026xxxx`):** it answers with PTP `0x2019` ("device busy"), so it's the remote (Wi-Fi/USB) code. Its class-0x12 allocations dereference the result with **no null check** (`0x90263efc`, `0x90264942`, `0x90264bc8`).
- **Still pipeline:** many class-0x12 users in `0x9005xxxx`–`0x9006xxxx` with computed sizes (`tmp/c12scan.py 0x12`). How much they hold during movie live view, or while a burst is still being written when playback opens, isn't known statically.
- `FUN_900e9f12` (an 88 MiB class 0x16 carve from 0x12) has no callers; class 0x16 has its own boot region.
- `0x901d4b36` is an allocator self-test (allocate, free, repeat), not a real user.

### When memory runs out
- **Record start:** `FUN_90112c28` returns 0, so recording doesn't start.
  - The six pieces are freed by a routine at `0x901125de..0x9011262c`, which null-checks each pointer and then releases the DCF handle (`FUN_9014e5c4`).
  - Not traced: whether that routine runs right after a failed start.
- **Playback/edit entry:** the 9 table buffers fall back to class 0, so they're safe. The 6 extras and the remote module would dereference null. That only bites if stock already had less than 2 blocks to spare at that moment.

### 3b sizing found by the block math
- **3b-lite:**
  - Stock 4 MiB already takes 2 blocks = **`0x50e800` (5.06 MiB)**.
  - Growing buffers 2 and 10 **and** the struct literal to `0x50e800` costs **0 extra blocks**.
  - The lists get ~1.29× bigger: roughly **72 min at 59.94p, ~2 h 54 at 25p**. This is an estimate; the layout script computes the exact figures.
- **Full 3b:**
  - 8 MiB and **`0xa1d000` (10.1 MiB)** both take 4 blocks (+2 over stock).
  - At 10.1 MiB the lists get ~2.5×: roughly **2 h 26 at 59.94p, ~5.8 h at 25p**.
- **Both depend on the 2.53 MiB block size.** If a running camera uses a bigger block, 3b-lite is just a small growth, which is still safe.
- **Changes for either:**
  - 2 table words (`0x90caaa84`, `0x90caaaa4`)
  - the `0x3ed800` literal (`0x900fecb0`)
  - the 11 layout words (`0x900fecb4..0x900fecdc`)
  - the 30 clip-length table words
  - the assembler guards
  - an emulator layout check (`tmp/idx2/layouttest.py` with the new struct size)
- **Side effects:**
  - Finalize writes a proportionally bigger `moov` (≤ ~struct size) through the 35 MiB cache, so a long clip takes a few seconds longer to stop.
  - The in-camera reader cap only affects files over 4 GiB, which it rejects anyway.

### Confidence
- **Writer-allocation side:** high.
- **Memory side:** 3b-lite low risk, full 3b medium-low risk.
- **Still unknown:**
  - how much class 0x12 the still pipeline holds during movie live view or right after a burst
  - which live-view mode carves the class 0x11 sub-pool
  - a write to the descriptor through a computed pointer

## 2026-11-30: 3b target fixed at 6 blocks + elapsed-time counter idea (owner's decisions)

### 3b: 6 blocks
- **Target:** buffers 2 and 10 and the struct size = **`0xf2b800` (15.2 MiB)**, exactly 6 blocks of `0x287400`.
- **Why:** the owner uses a dummy battery, so power isn't a limit, and the camera shouldn't limit itself.
- **Lists:** about **3.86×** the current struct (`0xf2b800 / 0x3ed800`). Rough clip limits, scaled from `long-titles`:

| Frame rate | `long-titles` | 6 blocks (estimate) |
|---|---|---|
| 59.94p | 56:40 | ~3 h 39 |
| 50p | 67:50 | ~4 h 22 |
| 29.97p | 113:20 | ~7 h 18 |
| 25p | 135:50 | ~8 h 45 (~250 GB at 64 Mbps) |
| 23.976p | 141:40 | ~9 h 07 |

- **Memory:** +4 blocks per mode (record 36 → 40, playback/edit 96 → 100). The worst known movie-mode combination is 58 + 40 = 98 of 136, with ~38 spare. Each writer needs one contiguous run of 6 blocks.
- **Other limits are OK:**
  - `moov` durations are u32 (timescale 60 000 → 19.9 h; 25 000 → 47.7 h).
  - Remaining-time minutes stay at 3 digits (≤ ~550).
  - Audio lists need about 9.375/s × ~33 000 s; the layout script must budget for that.
- **Fallbacks if 6 blocks misbehave on the camera:** 4 blocks (`0xa1d000`) or 3b-lite (`0x50e800`, 0 extra blocks).
- **Risk:** medium-low. The unknowns are unchanged from "3b memory dig".

### Elapsed-time counter (idea, nothing dug)
- **Problem:** while recording, the camera shows the time left. Working out how long the clip already is from the limit (e.g. 56:40 minus what's shown) is inconvenient.
- **Owner's decision (same day): a menu choice in the `i`-button menu** (movie live view), with three values:
  - **remaining only:** stock, and the default
  - **elapsed only**
  - **both**

  Elapsed = clip limit − remaining, unless the UI already keeps an elapsed count.
- **To dig first:**
  - where the recording-time overlay is drawn (rear LCD; maybe also the top LCD and HDMI)
  - whether the UI already keeps an elapsed count. 3a found "UI elapsed/remaining bookkeeping" near the record start `FUN_90112c28`; the menu's remaining time is `FUN_901137ea`.
  - the `i`-menu item table in movie mode: slot count, whether a slot is free, and how an item names its setting, values, strings and icon
  - a free byte in the saved settings, so the choice survives a power cycle
  - the strings: English only, or with the titles approach
- **Risk:**
  - The display part only touches the screen, so it's low.
  - The `i`-menu item and the saved-settings byte are new territory, so it's unknown until dug.
- **Fallback:** put the choice in a normal menu, or ship a fixed "both".

## 2026-11-30: `DVC_3947`, test 2 passed with the mic on (`long-titles`)

The file is in the project root and was only read.
- **Clip:** 35:57 (2157.205 s), 1080p59.94 HQ, mic on, 16 644 348 903 B (15.5 GiB), exFAT. Layout: `ftyp` (minor `20070900`), `mdat` (64-bit header) at `0x10`, then `moov` at `0x3dfff36a8` (1.4 MB) with `udta`/`NCDT`.
- **Video:**
  - 129 303 frames (> 108 000, so past the old limit)
  - `stts` 1 entry, timescale 60 000
  - `stsc` 2 entries: 30 frames per chunk, the last chunk 3
  - `ctts` 86 202 entries (0.67/frame)
  - `stss` 4 311 (one keyframe per chunk)
  - `co64` 4 311 entries
- **Audio:**
  - `sowt` 48 kHz, `stsz` `sample_size=1` count 103 545 842 (no table)
  - `stsc` 2 entries: 24 024 samples per chunk, the last 2 402
  - `co64` 4 311 entries, so **2.0 chunks/s**
- **`co64` check (`tmp/ilvcheck.py`):** offsets were rebuilt by interleaving video chunks (from `stsz`/`stsc`) and audio chunks (`samples × 4 B`), starting at `0x20`.
  - **0 mismatches** in both tracks, and the rebuilt end equals the end of `mdat` (`0x3dfff36a8`).
  - 3 198 video and 3 199 audio entries are ≥ 4 GiB.
  - **This is the camera proof of the co64 v2b write fix** (the DMA/cache bug is gone).
- **Sync and playback:**
  - The video and audio `mdhd`/stream durations are both 2157.205 s.
  - ffprobe parses the file cleanly, and ffmpeg seeks to 1100 s and 2150 s and decodes with no errors.
- **Owner report:** in-camera playback refuses the file. This is expected: the in-camera reader rejects files over 4 GiB (see the `long-titles` README, "Why it's safe").
- **Covers:** README test 2, with the mic on. Test 3 asks for 25p; 59.94p with sound is already in sync.

## 2026-11-30: test 3 passed (`DVC_3949`), delete check, FAT32 display, 3b built (`xl-titles`)

### Test 3 passed (`long-titles`, 25p, mic on)
- **Clip:** `DVC_3949.MOV` (project root, only read): 32:20, 1080p25, mic on, 11.5 GB (11 526 226 862 B), exFAT.
- **`co64` check (`tmp/ilvcheck.py`):** 4 042 video + 4 042 audio chunks, **0 mismatches**.
- **Sync:** both tracks 1939.800 s; the tail decodes.
- **Owner report:** in-camera playback refuses it (expected, > 4 GiB).
- **Covers:** README test 3. With `DVC_3947` (59.94p) both of the owner's main frame-rate families are proven with sound past the old limits.

### Open item (b): in-camera delete of a > 4 GiB file (passed in practice)
- The owner deleted `DVC_3949` in-camera. The card's used space afterwards, **411 clusters of 256 KiB**, matches the remaining files + filesystem metadata exactly, so the delete freed the whole cluster chain.
- **Not run:** `fsck.exfat -n` (needs unmount + root). Confidence that the FS is clean: high, not certain.

### FAT32 display
- A FAT32 card shows **8m08s** max at 1080p60 (mic on). That's exactly the FAT32 guard's design value, so the guard is active.
- An actual FAT32 stop just under 4 GiB hasn't been recorded (README test 5, partly done).

### File times (not a bug, dropped)
- The camera stamps files with the recording **start** time.
- Linux shows card times +1 h. Likely cause: the camera's time zone is set to UTC+0 while the clock shows CET, so the FAT/exFAT times are read as UTC. Not a firmware issue; the owner dropped it.

### 3b built: `fw/out/d7200-0104-xl-titles/` (6 blocks)
- **SHA256** `40d6549039f6c978ac258de783247041bfa1ed5105c6fb6db0f90fa6e477fa59`. README with a test plan.
- **Changes vs `long-titles`:** writer struct literal (`0x900fecb0`) + default sizes of buffer 2 (`0x90caaa84`) and buffer 10 (`0x90caaaa4`) = **`0xf2b800`**; the 11 layout words → **822 000 frames / 305 000 audio chunks**; the 30 clip-table words; the assembler guards scaled to the new size.
- **Clip table capped at 9:00:00** (precaution: keeps every clip length in seconds under 32 767 in case some 16-bit seconds count exists; none known, none ruled out).

| Frame rate | `long-titles` | `xl-titles` |
|---|---|---|
| 59.94p | 56:40 | **3:48:30** |
| 50p | 67:50 | **4:33:50** |
| 29.97p | 113:20 | **7:37:00** |
| 25p | 135:50 | **9:00:00** (cap) |
| 23.976p | 141:40 | **9:00:00** (cap) |

- **Specs (pinned):** `tools/patches/D7200_0104_hq64_co64b_xl.json` (`a4622963…e734`, dry-run only) and `D7200_0104_hq64_co64b_xl_titles.json` (`40d65490…fa59`).
- **Source:** `tools/cave/d7200_0104_co64.S` is now the 6-block version (sha256 `26732a8a…`). The long source is archived as `tools/cave/archive/d7200_0104_co64_long.S` (`ed3e194a…`).
- **Checks:** build gates, `selftest` ALL PASS, mkspec PASS (+ negative tests for the new guards), `tmp/emutest.py` 47/47, `tmp/idx3/layouttest.py` (new copy that reads the struct size from the package) PASS, and the control fails as expected.
- **Revert:** `long-titles` (`4253cf4b…b39b`). Smaller fallbacks: 4 blocks `0xa1d000`, 3b-lite `0x50e800` (see "3b memory dig").

### `xl-titles` very likely flashed + hour-field request
- **Owner report (end of day):** the remaining time now shows **`520m05s`**. `long-titles` can't show more than 141m40, and `xl-titles` caps 25p/23.976p at 540m, so `xl-titles` is very likely on the camera. **Inferred, not confirmed.** 520m05s < 540m suggests free space (or a different frame rate) is the limit; not checked (card not mounted).
- **3-digit minutes work** on the display (as predicted, ≤ ~550).
- **Owner request:** add an hour field to the remaining time (e.g. `8h40m05s`). To be dug together with the elapsed-time counter (same overlay / formatter).

## 2026-11-30: elapsed-time counter + hour field, read-only dig part 1 (time formatters)

Goal: find where the movie live-view remaining time (`135m50s`, now `520m05s`) is formatted, for the elapsed counter and the owner's hour-field request. **Not found yet**; this part rules out the obvious candidates.

### Every time-format string in B (ASCII; no UTF-16 time formats exist)
| String @ | Format | Referenced by (`adr`) | What it is |
|---|---|---|---|
| `0x9023ce60` | `%02dm%02ds` | `0x9023ce34` (`FUN_9023cde4`), `0x9023ceb8` (`FUN_9023ce8c`) | **Movie playback** (`CMoviePlayApplicationService`, debug names at `0x902fd3c8`), see below |
| `0x90163e04` | `%02dh %02dm %02ds` | `0x90163c42`, `0x90163cbe` | seconds → h/m/s via `snprintf` (`0x9015e358`); likely interval timer / time-lapse (not traced) |
| `0x9026e164` | `%02dh %02dm %02ds` | `0x9026e110` (buffer 12 B; a separate format at `0x9026e154` when hours ≥ 100) | same kind, not traced |
| `0x901f7474/78/94` | `%dm`, `%02d:%02d:%02d`, `-%dm`, `%3d.%2d` | `0x901f70e6..0x901f7180` | debug/statistics screen (64-bit counters into `sprintf` `0x9015e4c0`), not the overlay |

String pointers are never stored as literal words; code loads them with `adr`/`subw pc`, so search with an `adr` scan, not `tmp/litscan.py`.

### Movie playback time (`0x9023c000..0x90240000`), not the recording overlay
- `FUN_9023ce8c(screen, ms, mode, force)`: `s = ms/1000`; skips if `s == [0x100bb62c+0x10]` (cache) unless `force`; `snprintf(buf, 8, "%02dm%02ds", s/60, s%60)`; text → widget `0xac7` (`thunk_FUN_9010cafc(id, screen)` gets the widget, `FUN_901a8e74(str, n, 0xd)` sets text). 7 callers in the module, all passing `[0x102d8304]` (the struct at `0x102d82f8` + `0xc`).
- `FUN_9023cde4(screen, ms)`: widget `0xac8` = `"/"` (8 B copied from `0x903471cc`), widget `0xac9` = `%02dm%02ds` of `[0x102d8308]`. So playback shows **`position / total`**.
- The struct is filled by `FUN_9023b984` / `FUN_9023b9e8` (`CMoviePlayApplicationService_GetMoviePlayInformation`-style service calls).
- **Buffer is 8 B:** `520m05s` + NUL just fits; minutes ≥ 1000 or an `h` field would be truncated here. Only relevant if playback should ever show > 999 min (it can't: the in-camera reader refuses > 4 GiB files).

### Remaining-time sources (from earlier sections)
- `FUN_901119b4(ctx)`: clip limit = min(table, card time) → `ctx+0x3c` (ms). Callers: `FUN_90112c28` (record start, ×2), `FUN_901124f6`, `FUN_90113a14`, `FUN_90113b66`, and two places with no Ghidra function (`0x90113e38`, `0x90114042`).
- `FUN_901137ea(mode, &out)`: movie-menu remaining time per frame-size entry. **No direct callers and no pointer to it in B** (probably reached through a computed pointer).

### Conclusion so far
- The live-view countdown isn't built with any `printf` format string in B. It's most likely drawn with **digit glyphs / a number-field widget** (`"m"`/`"s"` as separate glyphs or strings), so no format string to patch.
- **Next (part 2):** follow the remaining-ms value from `ctx+0x3c` during recording (the two nofunc callers `0x90113e38` / `0x90114042`, and who subtracts elapsed) to the GUI side, then find the widget/glyph routine that draws it. That's also where an `h` field would go.
- Ghidra queries used: `tmp/q-rectime1..3.json` → `tmp/deep29..31/`.

## 2026-11-30: elapsed-time counter + hour field, read-only dig part 2 (LV countdown found)

**The live-view remaining time is drawn by `FUN_9019e45c`** (no direct callers; its pointer `0x9019e45d` sits in an overlay handler table at `0x9033c490`, next to the other `FUN_9019d9b0..9019ea57` overlay items). Confidence: **high** (only user of the only `%02um%02us` string in B; data path traced end to end).

### Data path (record module → screen)
1. `FUN_901119b4` → clip limit ms at `ctx+0x3c`, `ctx = 0x101f0630` (so `0x101f066c`).
2. `FUN_901118c8` / `0x90111dd0..` / `0x90113280..` publish it as **property `0xef0c` = limit ms**, and **property `0xef0d` = elapsed ms** (rounded down to whole seconds; `FUN_90089100` gives the elapsed time, capped at the limit). Setter `FUN_901b08ba(id, …)`, getters `FUN_901adb5c(id)` / `FUN_901b160c(id)` / `FUN_9019b490(id)`.
   - **An elapsed value already exists** (`0xef0d`), so the elapsed counter needs no new bookkeeping.
3. `FUN_90111880(limit, elapsed)` also posts **remaining seconds** as item `0x1d` (16-bit big-endian) into a 20-byte status packet (`FUN_900e69a2` → `FUN_9008355a`, sent with `FUN_9009fee4(0x12, …, 0x14)`). That's an external link (likely Wi-Fi/remote), **not** the screen.
   - `0x902614f6` (big-endian `rev` stores of `0xef0c − 0xef0d`) is the same kind of remote packet.
4. `FUN_901b5fc6` (screen-info builder, 13 callers) does `remaining_s = (0xef0c − 0xef0d) / 1000` (0 if negative) → **`u16` at `0x102b97f4 + 0xaa`** (`strh` at `0x901b63bc`). 16 bits = max 65 535 s (18:12:15), so the xl cap of 32 400 s fits.
   - Other readers of `+0xaa`: `0x901b84ec`, `0x901b8512` (not traced; same module as the builder).
5. `FUN_9019e45c`, overlay item `0x19`, slot 7, text widget id `0x34`:
   - `s = ldrh [0x102b97f4+0xaa]` (skipped if `[+0xb8] != 0`), `min = s/60`, `sec = s%60` (`0x9015e4d8`).
   - If `[+0xb8] == 0` and `[+0x69] != 0` → text `"--m--s"` (`0x9019e87c`).
   - Else (`0x9019e5ba..0x9019e5d0`): `snprintf(sp+4, 7, "%02um%02us", min, sec)` (fmt `0x9019e888`), then `buf[6] = 0` (`strb` at `0x9019e5ca`), then `FUN_9019ced6(0x34, 0x19, 7, buf, style)` (style `r5` from the table at `0x9033c2e6`; forced to `0x315` when `FUN_901142e8() == 8`).
   - Stack: `push {r1–r11, lr}`, so the buffer is the two slots `sp+4..sp+0xb` = **8 B**; `sp+0` holds the 5th argument; `sp+0xc` is saved `r4`.
   - `FUN_9019ced6` sets up the widget and calls `FUN_901a8e74(text, len_byte, 0x34)`; `len_byte` is item `+0x20` of a layout table built in RAM (`[0x90ceaccc + 0x19*4]` = `0x100e6670` at runtime), so the widget's max length isn't known statically.

### What this means for the display
- **At most 6 characters are shown** (size 7 and the forced NUL at `buf[6]`). Stock never needs more (`20m00s`). With 3-digit minutes the code produces **`135m50` / `520m05`** (the `s` cut off). The owner reported `520m05s`; **to confirm on the camera** (if a trailing `s` really shows, something else draws it and this needs another look).
- `%02ds` at `0x9019d31c` (`adr` at `0x9019d016`, `sprintf` into a buffer, widget `0x2f`, item 5) is a different overlay item (seconds-only count, likely self-timer/interval); not the movie countdown.
- Part 1's verdict "not printf-formatted" was **wrong**: part 1 only searched `%…d` formats; this one uses `%02u`.

### Patch options (none built; owner's go needed)
- **Hour field, smallest (recommended):** branch the 0x18-byte format block `0x9019e5ba..0x9019e5d0` to a cave routine that formats `"%uh%02um"` when `s ≥ 3600` (`8h40m`, ≤ 6 chars, fits the existing buffer and widget) and the stock `"%02um%02us"` otherwise. No layout or stack change. Seconds hidden while ≥ 1 h remains.
- **Hour field, full `8h40m05s`:** 8 chars + NUL > the 8-byte buffer, so the cave needs its own stack buffer and must call `FUN_9019ced6` itself; risk: the widget's length byte / pixel width (unknown, RAM layout table) may clip or overlap the next item. Needs a further dig (find who builds `0x100e6670`).
- **Elapsed counter:** same hook; `s = FUN_901b160c(0xef0d) / 1000` instead of `+0xaa`. "Both" needs a second text widget (none identified). The `i`-menu item + a saved setting byte are **not dug yet**.

Ghidra queries: `tmp/q-rectime4..7.json` → `tmp/deep32..35/`. New scratch tools: `tmp/movwscan.py` (movw/literal scan for an imm16), `tmp/fieldscan.py` (base literal + field displacement access scan).

## 2026-11-30: elapsed counter + hour field, read-only dig part 3 (owner's answers, widget width, movie `i`-menu)

### Owner's answers
- The camera shows **`520m05`** (no `s`): confirms the 6-character cut-off from part 2 (`snprintf(…, 7, …)` + `buf[6] = 0`).
- **Hour-field design chosen:** `8h40m` while ≥ 1 h remains, stock `59m59s` below (part 2 "smallest" option). Not built yet.

### Widget width (moot for the chosen design)
- The overlay layout objects are **initialised data**: RAM `0x100e5800..0x100e8000` = B image at **RAM + `0x810c2954`** (found via the self-pointers `obj+8 == obj+0xc`). Screen `0x19` = RAM `0x100e6670` = B `0x911a8fc4`, items from `0x100e667c`, stride `0x24`.
- Item layout (from `FUN_9019ced6`): `+0x0a` 4×u16 rect (LCD), `+0x12` 4×u16 rect (other output, picked when `[0x100b0a66] == 1`), `+0x1c` widget pointer (runtime), `+0x20` text-length byte (0 in the image, filled at runtime). Items 0–5 of screen `0x19` are 88×36 px boxes (e.g. `(4,88)-(92,124)`).
- Item 7 (the countdown) sits after a nested header at `0x100e6754` (`{0,0x839},{0x839,6}, 0x100e66d0`), so its static bytes don't decode cleanly; not resolved.
- **Why it doesn't matter:** `8h40m` is 5 characters; the camera already draws 6 there (`520m05`) without problems. Remaining risk: whether this font has an `h` glyph (other screens print `h` with a different code path). **Check on the camera after flashing.** The longest possible text is `9h00m` (xl cap); the u16 maximum would be `18h12m` (6 chars), still fine.

### Movie `i`-menu (medium-high confidence)
- **Descriptor** at `0x91044f18` (referenced from the screen table at `0x911b4d0c`, entry for id `0xa`): `{rects 0x91044eb0, items 0x91044ec0, count 11, 0x91044ea0, 0x319, 0, handler 0x9026d7e3, handler 0x9026d50d, cursor map 0x91044e94, 0x91044e2c}`.
- **Items** `0x91044ec0`, 11 × `{u32 index, u32 string id}`: 0 Image area (908), 1 Frame size/frame rate (1258), 2 Movie quality (1009), 3 Microphone sensitivity (1012), 4 Frequency response (1339), 5 Wind noise reduction (1323), 6 Set Picture Control (978), 7 Destination (486), 8 Monitor brightness (715), 9 Highlight display (1391), 10 Headphone volume (1320).
- **Rects** `0x91044eb0`: two column boxes (`(0xa4,4)-(0x26a,0x2c)` and `(0x17a,4)-(0x340,0x2c)`), so the grid is **2 columns**: 11 items in 6 rows leave **one empty cell** (to confirm on the camera).
- **Cursor property `0xe41f`** (map at `0x91044e94` = `{0xe41f, 0x91044e3c, 11}`): pairs `{code, index}` = (0,0) (1,1) (2,2) (4,3) (7,4) (8,5) (0xb,6) (5,7) (6,8) (3,9) (9,10). **Code `0xa` is unused**: a natural code for a 12th item.
- `FUN_9026d6ec`: widget `0x8004` is shown only when `0xe41f == 0xb` (Picture Control) and property `0xe3de == 1`.
- The module is around `0x9026d000..0x9026e200`; it also holds the `%02dh %02dm %02ds` formatter at `0x9026e110` (likely the Destination item's card-time display).
- **Not found yet:** where an item code is dispatched to its setting page, how a cell draws its current value, and a free saved-settings byte.

### What a 12th `i`-menu item would need (estimate; nothing built)
1. A 12-entry copy of the item table in the cave (`{11, string id}`), and the descriptor's pointer + count changed (2 words), plus a 12-pair cursor map with code `0xa`.
2. A string: no "time display"-like string exists in the UI table (searched English); the titles hook (`0x9013033c`) could serve new text for a chosen ID.
3. The dispatch for code `0xa` (open a 3-option page, or cycle on OK) and a value icon/text for the cell: **the big unknowns**.
4. A persistent setting byte (not dug).
- **Simpler fallbacks:** (a) a build-time choice (remaining / elapsed) with no menu; (b) one of the existing items' long-press/alternate paths (not dug).

Ghidra queries: `tmp/q-imenu1.json` → `tmp/deep36/`. Strings dump: `tmp/strings_en.txt` (id → English text).

## 2026-11-30: hour field built (`xl-titles-hour`), owner confirmed the movie `i`-menu

- **Owner's `i`-menu check:** the 11 items on the camera are exactly the 11 in the descriptor at `0x91044f18` (part 3), in that order. Whether one grid cell is empty wasn't reported.
- **Built:** `fw/out/d7200-0104-xl-titles-hour/` (SHA256 `0e0ed3df…0c8c`, NOT flashed). The spec is `D7200_0104_hq64_co64b_xl_titles_hour.json` (pinned), and the source is `tools/cave/d7200_0104_hourfield.S`.
  - **Site:** `0x9019e5ba` (12 B, the `snprintf` setup + `blx`) becomes `b.w lvtime_hook`.
  - **Cave:** `0x90277800..0x90277872` (114 B). It formats from the stock minutes (`r3`) and seconds (`r1`) with digit loops and resumes at `0x9019e5c6`.
  - **Output:** `%uh%02um` from 60 min up; below that, the same text as stock `%02um%02us`.
  - **Why no `snprintf`/divide call:** both are ARM code reached by `blx` (`0x9015e358`, `0x9015e4d8`), and `mkspec.py` forbids `blx` in caves.
- **Checks:**
  - mkspec PASS
  - build gates PASS
  - selftest ALL PASS (gate 5 covers the new spec)
  - emutest 47/47
  - `tmp/hourtest/hourfmt_emu.py`: 65 536/65 536 (every u16 value, run on the built package's B block, frame and stack checked)
- **Text styles:** text style `0x34` (this widget's first argument to `FUN_9019ced6`) is used by no other caller of `FUN_9019ced6`. The others: `0x2d` draws `1/`, `0x32` draws `K`/`k`, `0x33` draws `X`.
  - The style table is at RAM `0x100a609c` (12 B entries; read in `FUN_901a8e74`).
  - It is **not** at RAM + `0x810c2954` in B: the bytes there don't look like style entries. So it's still unknown whether style `0x34`'s font has an `h`. **Camera check.**

### Movie `i`-menu dig, part 4 (started; read-only, nothing built)
- **Descriptor handler `0x9026d50d`** (thumb `b` to `FUN_9026d4b6`). The real function is `0x9026d50e(kind r0, value r1)`: it is the **cell value-icon picker**.
  - `FUN_9026d610` stores it as a function pointer at `[DAT_901c4df0 − 0x18]`.
  - It switches on a *kind*, not on the cursor code: kinds 0, 6, `0xa`, `0xc`, `0x16`, `0x17`.
  - For each kind it looks up the value in a `{value, icon}` pair table with `FUN_901ffa2e(table, n, value, default)`: `0x91046d08` (8), `0x91046d48` (4), `0x91046d68` (6), `0x91046d98` (3), `0x91046db0` (5), `0x91046dd8`/`0x91046de0` (1).
  - It then draws the icon via `FUN_901a1d58(icon, ctx)`, or `FUN_901a875e` / `FUN_901a8904` for kind `0x17`.
  - The result is stored at `0x10424950[value]`.
- **Descriptor handler `0x9026d7e3`** is the screen-open hook. It creates widget `0x8004` with `FUN_901c538a(…, 0x8004, string 0x97d, 0, {0x69, 0x319, 0x100f1f78, 0x100f1f78})`, then tail-calls `FUN_9026d6ec` (the Picture Control extra widget).
- **Small getters `0x9026d76a` / `0x9026d7a4`:** they map properties `0xe3eb`/`0xe3ec` and `0xe3ed`/`0xe3e7` to icons through RAM pair tables at `0x100f2150`, `0x100f2188`, `0x100f21c0`, `0x100f2260`. These are the per-item value getters (which item each belongs to isn't traced yet).
- **Still open:**
  - where the cursor code (`0xe41f`) dispatches OK to a settings page
  - the item → kind/getter table (probably the `0x91044e2c` / `0x91044ea0` descriptor fields)
  - a free saved-settings byte
  - **Assessment:** a 12th item means a new kind + icon set + settings page in a widget framework that's only half-mapped. It's at least several more dig rounds, with **medium-low** confidence of a clean result. The fallbacks from part 3 (a build-time choice, or reusing an existing item's alternate path) stay much cheaper.

## 2026-11-30: `xl-titles-hour` on the camera, remaining-time readers, elapsed source (read-only digs)

### Camera result
- The owner flashed `fw/out/d7200-0104-xl-titles-hour/` (`0e0ed3df…0c8c`). The movie LV remaining time shows **`8h40m`** (owner wrote "8h40m "; the trailing blank is just the unused 6th cell of the 7-byte field). **The `h` glyph exists in text style `0x34`**: the medium-high camera risk is resolved.
- Not yet reported: the < 1 h case (`MMmSSs`) and the text during recording.

### Dig 4: other readers of the remaining time
- **Time-like format strings in B** (scratch `tmp/fmtscan_lv.py`, refs via `tmp/adrscan_lv.py`; all are reached by `adr`, none by literal):
  - `%02um%02us` `0x9019e888` ← `0x9019e5be` (the patched LV formatter, `FUN_9019e45c`)
  - `%02dm%02ds` `0x9023ce60` ← `0x9023ce34`, `0x9023ceb8`: input in ms (`/1000` then `/60`), widgets `0xac8`/`0xac9`, other screen; not fed by `0x102b97f4+0xaa` or `0xef0c`/`0xef0d`. Unrelated timer (medium confidence on what it is).
  - Others (`%02d:%02d`, `%02d:%02d:%02d`, `%02dh %02dm %02ds` at `0x90163e04`/`0x9026e164`, `%02ds`, `%dm` …) are clocks, timecodes or menu values; none reads the movie remaining field.
- **Halfword accesses `[reg,#0xaa]` within 0x600 B after a literal load of `0x102b97f4`** (scratch `tmp/aascan_lv.py`):
  - `0x9019e4ac` `ldrh`: the LV formatter (patched)
  - `0x901b63bc` `strh`: **the writer** (below)
  - `0x901b84ec`, `0x901b8512`, `0x901b860a` `ldrh` in `FUN_901b84da`: change detector against the previous copy at `0x102b98f4` (fields `+0x68`, `+0x69`, `+0xaa`, `+0xb8`, `+0xe5`, `+1`), sets redraw flags, and the low-time states (`cmp #0x1e` = 30 s, `cmp #0x3c` = 60 s). No text.
  - Limit: derived pointers (base + k, then `[rX,#0xaa-k]`) would escape this scan. Confidence medium-high that there's no other text formatter.
- **Remote/PTP:** `0x902614f6..0x90261514` packs `(0xef0c − 0xef0d)` ms big-endian (`rev`) into a remote/LV info packet (`[r4+0x40]`). The apps format it themselves; unaffected by the hour patch.
- **Top LCD:** no reader found (segment display). **HDMI:** most likely the same OSD as the rear LCD; not provable statically (medium). An owner check with an HDMI monitor would settle it.
- **Result:** the hour build covers every in-camera text of the movie remaining time (high, HDMI medium).

### Dig 3: elapsed source
- **Writer of `0x102b97f4+0xaa`** (`0x901b6396..0x901b63bc`): `r5 = prop(0xef0c)`, `r0 = prop(0xef0d)` (getter `FUN_901b160c` → `FUN_901adb5c`, bank-dependent tables, no fixed RAM address); if `r5 < r0` store `r7`, else store `uxth((r5 − r0) / 1000)` (`blx` divide). **remaining = (limit − elapsed) / 1000.**
- **`0xef0d` = elapsed recording time in ms** (high confidence):
  - Set at `0x90111db0..0x90111df4`: `FUN_90089100(&t)` (→ `0x90089d96`) gives the current time; capped at `[0x101f0630+0x3c]` (the limit); **rounded down to whole seconds** (`/1000`, `*1000` when there's a remainder); written with `FUN_901b08ba(0xef0d, t)` only when changed; then `0x90111880(limit, t)`.
  - Same pattern at `0x90113280..0x901132aa` (base `0x101f06c0 − 0x90` = `0x101f0630`).
  - Reset in `0x901118c8`: `0xef0c` re-set from `[0x101f0630+0x3c]` when changed, `0xef0d` set to 0 when non-zero (also `0xe826`/`0xe827` from `+0x40`/`+0x44`).
- **`0xef0c` = limit in ms** (`[0x101f0630+0x3c]`); the owner's `520m05s` < the 540 min 25p cap shows it includes card space.
- **Why not reuse `+0xaa` for elapsed:** `FUN_901b84da` drives the 30 s / 60 s low-time states from it, so elapsed there would trigger them at every clip start.

### Owner's decision (2026-11-30): "auto" mode
- **Remaining while idle, elapsed while recording**, in the same 6-char LV field (with the hour format). A side-by-side "both" would need a second widget slot (much more digging) and is dropped for now; the `i`-menu item is not needed for this.
- **Plan:** at the writer site (`0x901b63a8..0x901b63bc`, elapsed ms in `r0`) also store elapsed seconds (`/1000` by multiply, no `blx`) in a **spare halfword** of the `0x102b97f4` struct; the LV hook picks elapsed when it's non-zero. Next dig (read-only): prove a spare halfword (struct ≤ 0x100 B, copied to `0x102b98f4` for change detection), check whether a changed elapsed value alone triggers a redraw, and confirm `r4` still holds the base at `0x9019e5ba`.

### Elapsed "auto" mode: storage dig (read-only, nothing built)
- **Site registers:** both real paths into the hour site (`0x9019e4c8`, `0x9019e4d0`) have `r4 = 0x102b97f4`; `0x9019e5b8` has no references (dead `b`).
- **Spare halfword in `0x102b97f4`: not provable cheaply.** Scratch `tmp/structmap_lv.py` (→ `tmp/structmap_lv.txt`, 336 literal loads, linear-sweep register tracking) leaves gaps (e.g. `+0xa4..+0xa7`, `+0xf5..+0xfb`), but the main filler `0x901b5fc6..` moves its base register (`[r5,#-0x15]`, `[r5,#0x7c]` …) and ~30 calls receive the base or `+0x100` (`0x901b26b8` ×28, `0x901b6a04`, …). Gaps are not evidence. **Parked.**
- **Cave data in B is not writable:** MMU L1 at `0x90278000`: sections `0x900..0x910` = `0x9xx0842e` (APX=1 AP=01 = privileged read-only, C=1 B=1, domain 1); RAM `0x100..0x102` = `0x1xx14426` (AP=01 = privileged RW, TEX=4 C=0 B=1). A store to a B cave word would fault unless domain 1 is manager (DACR not checked).
- **No storage needed. The raw sources are at fixed RAM addresses:**
  - **elapsed ms:** `FUN_90089100(&t)` = `b.w 0x90089d96`: `t = [0x100bda68 + 0x28]` = **`[0x100bda90]`**. Its sibling `FUN_90089104` (`0x90089da0`) reads `[0x100bda68+0x24]` when byte `[0x100bda68] == 1`, else calls `0x902534d8`; `0xef0d` uses `FUN_90089100`.
  - **limit ms:** **`[0x101f0630 + 0x3c]`** (= `0xef0c`). `0xef0d = floor(min(t, limit) / 1000) * 1000`.
  - **recording state (medium):** struct `+0x68` = `[0x102b9784 + 0x42]` (`FUN_901a3728`, stored at `0x901b638e..0x901b6394`). The stock 30 s / 60 s low-time warning in `FUN_901b84da` only fires when `+0x68 ∉ {0, 3}`, so that's very likely "recording". `FUN_901a3730` has the same {0, 3} test plus extra states.
- **Proposed hook (one site, the existing hour cave):** if `[r4+0x68] ∉ {0, 3}`: `e = min([0x100bda90], [0x101f0630+0x3c]) / 1000` (umull by `0x10624dd3`, `>> 38`; addresses by `movw`/`movt`, no literal pool, no `blx`), format `e` with the hour format; else format the remaining time as now. Redraws: during recording the remaining value changes every second, so the field is redrawn every second (the change detector), and the elapsed read at draw time is current.
- **Open (camera only):** `+0x68` values while idle, recording and right after stop; whether `[0x100bda90]` is ever stale. The first second of a clip shows `0m00s`-style elapsed or remaining depending on when `+0x68` flips.

## 2026-11-30: auto-mode time field built (`xl-titles-hourauto`)

- **Owner's choice:** hours always two digits (`01h23m`, full 6 chars). Auto mode: remaining while idle, elapsed while recording.
- **Built:** `fw/out/d7200-0104-xl-titles-hourauto/` (SHA256 `083f7e45…56a7`, NOT flashed). The spec is `D7200_0104_hq64_co64b_xl_titles_hourauto.json` (pinned, base `xl_titles`), and the source is `tools/cave/d7200_0104_hourauto.S`.
  - It replaces the hourfield patch: same site `0x9019e5ba`, cave `0x90277800..0x902778bc` (188 B).
- **Hook logic:**
  - If `[r4+0xb8] == 0` and `[r4+0x68] ∉ {0,3}`: show elapsed = `min([0x100bda90], [0x101f0630+0x3c]) / 1000` (umull magic), capped at 65 535 s.
  - Otherwise show stock remaining `r3:r1`.
  - Format: `%02uh%02um` from 60 min up, else `%02um%02us`.
- **New stock detail:** the site is also reached from `0x9019e4c8` when `[+0xb8] != 0`. In that state r9 stays 0, so stock shows `00m00s`. The hook keeps stock text there.
- **Checks:**
  - mkspec PASS
  - build gates PASS
  - selftest ALL PASS (gate 5 covers the new spec)
  - emutest 47/47
  - `tmp/hourtest/hourauto_emu.py`: 292 157/292 157. It covers idle, `+0xb8`, every elapsed second, other state values, the limit cap, and no RAM writes.
  - Control on `xl-titles-hour`: FAIL 99 409/292 157 (expected).
- **Open (camera):**
  - whether `+0x68 ∉ {0,3}` really means recording
  - the switch timing at start/stop

## 2026-12-01: public repo, tidy-up

- **Camera:** the owner flashed `xl-titles-hourauto` (`083f7e45…56a7`) and reports it works: remaining when idle, elapsed when recording, about 1 s lag at start/stop (accepted). This confirms `[0x102b97f4+0x68] ∉ {0,3}` = recording, at least for normal start/stop.
- **Repo:** https://github.com/papepopa/d7200fw (public, GPL-3.0, branch `main`). It contains:
  - `README.md` (risks, builds, tool guides, AI disclosure: Claude Opus 5.5)
  - `LICENSE`, `.gitignore`
  - `tools/`, `tests/`, `scratch/`, `ghidra/scripts` + query JSONs
  - this log, and the build READMEs
- **Not in git:**
  - `fw/orig/`, `fw/dec/`, every `.bin`/`.exe` and the `diff-report.md` files
  - `ghidra/proj/`, `tmp/`, the upstream clone, the videos
  - `notes/handover.md`
  - The specs carry at most 244 non-zero original Nikon bytes each (the replaced bytes).
- **Moved out of `tmp/`:**
  - to `tests/` (paths fixed; all re-run PASS): `emutest.py` (47/47), `ucshim.py`, `layouttest.py` (from `tmp/idx3/`, PASS), `hourfmt_emu.py` (65 536/65 536), `hourauto_emu.py` (292 157/292 157)
  - the other 30 analysis scripts to `scratch/`
  - Older entries in this log still say `tmp/<name>.py`. `tmp/idx2/layouttest.py` and `tmp/idx2/emutest_before.py` stayed and no longer find `ucshim`.

## 2026-12-01: focus peaking feasibility (read-only)

Goal (owner): a reliable in-focus aid in movie live view for a manual-focus Rokinon 135 mm f/2 at 25p/50p, before and during recording. Nothing built or patched. Scratch: `tmp/fp_tasks.py` (every Thumb `blx` to the task-create `0x9015e450` + its name), `tmp/fp_strings_b.txt`, `tmp/q-fp1..8.json` → `tmp/deep-fp1..8/`.

### Verdict (ranked by value / risk)
| Option | Verdict | Confidence |
|---|---|---|
| **(A') focus meter computed by our own code** from a small window (e.g. 128×64 px) of the LV image, shown as a bar or number | **Best candidate, but not feasible yet.** Cheap on CPU; it's blocked on two unknowns: the live LV buffer address per frame, and a ≥ 5 Hz hook. 2–4 more dig rounds; chance they pan out **~30–40 %** | medium on the blockers, low on the outcome |
| **(A) focus meter from the contrast-AF values** | **Not feasible as asked:** the raw evaluation values weren't located. Even if found, they're likely only computed while AF runs (unverified), which a manual lens never triggers. (A') needs neither | medium |
| **(C) smaller helpers** | Auto-magnify: **not possible**, since a manual lens gives no focus-ring signal. Bigger magnification: not dug. Stock magnify during recording: an owner check costs nothing | high (auto), — (rest) |
| **(B) true peaking overlay** | **Not feasible under the current rules, and high risk even with rule changes:** no per-frame CPU hook found, no free RAM, the overlay owner and its sync are ARM/indirect calls, and ~20–40 % of a core at 25p/50p (estimate below) | medium-high |

### Q1: no dormant peaking (high)
- **UI strings** (`tmp/strings_en.txt`, 2 012 English ids): nothing for peaking, focus aid or zebra. The closest:
  - **Color sketch** effect (ids 1176/1177; help 1648 "The camera detects outlines and adds color … Adjust settings during live view"; settings 1831 "Vividness", 1832 "Outlines")
  - retouch **Color outline** (1175)
  - "Highlight display" (1391) is playback blinkies
- **ASCII in B:** `COLOR SKETCH`, `COLOR OUTLINE`, `SHARPENING`, `CONTRAST`. No peak/edge/focus-aid names. **A block:** a separate small MCU with its own kernel (`eventflag`, `mailbox`); not the LV image path.
- **C++ RTTI in B** (`0x910991b8..`): `ImageCalc::CMipuEdge{,Lv,Still}`, `CMipuApertureEdge{,Lv,Still}`, `CMipuMain{Lv,Mv,Still}`, `CMipuDebayerLv`, `CMipuNRLv` … These compute **ISP parameters** (sharpening = "aperture edge", NR, debayer) for LV, movie (`Mv`) and stills. They're edge *enhancement* settings, not an edge map the CPU can read. Whether the ISP can write an edge map anywhere: not shown (low).
- So the hardware has an edge filter (sharpening, and the Color sketch effect), but no hidden peaking feature or UI. Nikon's manual says Color sketch movies play back as a slide show of stills (from memory, not checked in firmware), which hints the sketch path isn't real-time.

### Q2: the live-view image (partly found)
- **Display API** (all Thumb, `bl`-callable):
  - device 1 = rear LCD, device 2 = HDMI (`FUN_901a1908()` = HDMI active)
  - 4 layers per device. Layer kinds (bytes at `0x902ccbbc`): 0, 1 = image layers (descriptor with up to 9 fields, format codes from `0x902ccbcc`); 2, 3 = bitmap layers (addr, width, height, pitch)
  - lock `FUN_90110424(dev, layer, kind, &desc)` → descriptor via `FUN_90110352`; commit `FUN_9011059c(dev, layer, &desc, rect)`; unlock `FUN_901104e2`
  - commit and unlock post to the display driver (`FUN_9010f01e` → `FUN_9010cbe8(4, dev, layer, …)`) and **wait for its answer**
  - current layer object: `FUN_9010ff98(dev, layer)` = `[FUN_9010f9da(layer, dev) + 8]`
- **LCD image layer = 640×424** (`0x280`×`0x1a8`); the HDMI image is scaled to 1920×1080 (`0x780`/`0x438`). Source: the blit setup in `FUN_9006ac24`.
- **Format:** layer 0's clear in `FUN_901a8bfc` writes 32-bit words of Y=0 / Cb=Cr=`0x80` (`FUN_901a8052(…, 0x8080)`), so it's **packed YCbCr 4:2:2, 2 px per word** (medium).
- **`CapDspLVCont` (task body `FUN_9006ac24`) is NOT the live feed** (medium-high), even though it locks layer 0 and blits 640×424 / 1920×1080 images with the 2D engine (`FUN_901fcd3a` → `FUN_90135b24` submit, `FUN_901fd0e2` wait). Its mailbox (`0x103b6670`) is fed by the still-capture module (context `0x100d2f74`, events `0x20000814`, `0x90072098`); its siblings are `CapWrtC`/`CapWrtP`; messages are ≥ 0x8dc-byte capture jobs; and it arms a 1000 ms timer after each image. It shows **captured stills during LV**.
- **LV memory:** at LV start `FUN_900e99ca` carves a **146 MiB class 0x11 sub-pool** (`0x926d000`, 28 blocks of `0x53ac00`) from class 0x12. The only class 0x11 allocation (`0x900e9c70`) takes `0x310600` / `0x324d80` / `0x376580` / `0x38c700` B, chosen by the mode byte `[+0x9c]`. These don't factor into one clean frame size (several planes + padding?), so the LV resolution, stride and buffer count stay **unknown**.
- **Not found:** who writes the live frames, and who swaps layer 0 per frame. Most likely the ISP/resizer DMA writes the display buffers and the CPU only flips addresses in an ISR or driver (ARM-side), so there may be **no per-frame CPU task at all** (low-medium). No small thumbnail/preview buffer found. The 640×424 layer-0 image itself is the smallest known candidate, if its address can be read from the layer descriptor (`FUN_9010ff98(1, 0)`) while LV runs: the key open question for (A').
- **MMU (static L1 at `0x90278000`):**
  - RAM `0x10000000–0x11ffffff`: cached write-back
  - **RAM `0x12000000–0x4fffffff`: Normal non-cacheable** (TEX=1 C=0 B=0)
  - **`0xc0000000–0xffffffff`: a cached alias of physical `0x10000000–0x4fffffff`**
  - strongly-ordered IO at `0x98000000–0xafffffff`, `0xb80`, `0xbc0`, `0xbe0`
  - So big pools (if above `0x12000000`, as the 344 MiB class 0x12 must be) are **uncached** in their normal view: reading DMA-written frames is coherent but slow. The cached alias would need `DCIMVAC` per line, risky if any code uses that alias.

### Q3: contrast-AF evaluation (not found)
- **AF result path:** the LV control dispatcher `FUN_90146250` (context `0x100a3a84`) builds a 0x160-byte AF info block on its stack and posts it as message `0x20002001` (`0x90146420`). The task **`AF_AREA`** (created at `0x901b3142`, entry `0x901b2fa8`, context `0x100a7c58`) copies it to `0x1019aa08` (`0x901b3148`) and redraws the AF frame from bytes `+0x158..+0x15c`.
- The bytes `+0x159..+0x15c` come from `FUN_9017340c` / `FUN_90174618` / `FUN_90170f72` / `FUN_90173412`, which are **settings/state getters**, not evaluation values.
- `FUN_90047e02` (called from the same dispatcher) is the **face/subject tracker** (35 slots of x, y, size with hysteresis), not contrast AF.
- The raw contrast evaluation (ISP statistics) **wasn't located**, so its storage, rate, and whether it runs in MF or while recording are all unknown. Next lead, if wanted: the jump table of `FUN_90146250` (`0x90078d5e`, Ghidra lost it) and the other cases of its message switch.

### Q4: overlay drawing (found)
- **Primitives:**
  - text: `FUN_9019ced6` → `FUN_901a8e74` (known)
  - **rectangle fill, 32 bpp:** `FUN_901a8052(base, x0 | y0<<16, x1 | y1<<16, pitch_px, [sp] colour)` (Thumb; plain `stm` loop, byte-swapped colour)
  - byte fill through the 2D engine: `FUN_901a86b4` → `FUN_901fcf62`
  - layer clear: `FUN_901a8bfc`
  - shapes: a **vector renderer object** `[0x90216794]` = `0x100bcba0` (vtable `+4` shape, `+8`, `+0xc` blit to target, `+0x10` **cache clean (addr, size)**, `+0x18` fill), used by the AF frame drawer `FUN_901e5732`. All of these are **indirect calls** (forbidden by mkspec)
- **Who draws where:** `AF_AREA` draws the AF frame on **layer 3** of device 1, and of device 2 when HDMI is on. It locks with `FUN_90110424(dev, 3, 6, …)`, draws, calls `+0x10` to clean the cache, then unlocks (`0x901b2ef4..0x901b2f94`).
- **Format and buffering:** layer 3 is 32 bpp with alpha (the `0x8080`/`0xff` clears suggest it: medium). Palette: none seen for 32 bpp. Double buffering: unknown. The lock checks that the caller's buffer is the current one (`FUN_9010ff98`), and the commit waits for the driver.
- **While recording:** yes. The time field (1 Hz) and the AF frame both redraw during recording.

### Q5: timing and CPU
- **Hooks:**
  - known periodic: the LV overlay item handlers (`0x9033c490` table; the time field `FUN_9019e45c` redraws on change, **1 Hz while recording**: too slow for a meter unless forced)
  - event-driven: `AF_AREA` (flags `0x7ff`, `0x901b2fc8`), the LV control dispatcher `FUN_90146250`
  - **no per-LV-frame CPU callback found** (see Q2)
- **CPU:** ARMv7-A with MP extensions (20 `MPIDR` reads; by-address cache ops `DCCIMVAC`/`DCIMVAC`/`DCCMVAC` in `0x910ee…`). Clock not found (the kernel clock init names 400/200/50/48 MHz).
- **Estimates** (assumptions: one core at **400 MHz** (halve the times if 800 MHz); uncached DRAM load ≈ 100 cycles; cached line fill ≈ 150 cycles / 32 B; packed 4:2:2 at 2 px per word):
  - **(A') meter, 128×64 window, Y of every 2nd px:** 4 096 uncached loads + ~8 cycles of math each ≈ 0.45 M cycles ≈ **1.1 ms per update** → at 10 Hz **≈ 1 % CPU**. Fine.
  - **(B) peaking on 640×424, 2×2 subsampled (67 840 samples):**
    - uncached ≈ 100 k loads ≈ 10 M cycles ≈ **25 ms per frame**: more than a 50p frame (20 ms), ~63 % of a core at 25p
    - via the cached alias + invalidate: 17 k lines ≈ 2.5 M + 0.7 M math ≈ **8 ms per frame** (20 % at 25p, 40 % at 50p), plus writing and clearing a 1.08 MB 32 bpp mask (≈ 2–3 ms by CPU, or the 2D engine via an indirect path)
    - every 3rd frame: ~7–15 %

    CPU-wise it's possible at reduced rate; the plumbing blocks it.

### Q6: state and memory
- **No provably free RAM.** The earlier struct-gap dig (`0x102b97f4`) was parked because gaps aren't evidence. Caves are read-only (MMU).
- **Ways around it:**
  - (A') can be **stateless**: recompute the window, draw the bar, keep nothing. No peak-hold then; a peak marker would need 4–8 B of proven RAM.
  - State could also live in our own pixels (read back the bar we drew), but that's fragile.
  - A runtime buffer from the class 0x12 allocator `FUN_901b3b7a` is `bl`-callable, but its pointer needs a RAM word: the same problem again.
  - (B) needs a full-screen mask, i.e. a buffer + a RAM pointer + an owned layer.

### Q7: risks
- **Stall:** commit/unlock **wait** for the display driver. A hook that stalls in the UI or `AF_AREA` task freezes the OSD; inside a driver/ISR path it could freeze the LCD/HDMI image. Watchdog: not dug (unknown).
- **Encoder (64 Mbps, co64):** encoding and the write path are hardware + DMA, but the cache writer task shares the CPU and bus. (A') at ~1 % is negligible; (B) at 20–40 % plus ~25–50 MB/s extra DRAM reads at 25p/50p is a real risk for dropped frames or buffer overruns while recording.
- **HDMI:** a bar drawn into device 1 layer 3 won't show on HDMI unless also drawn into device 2 (AF_AREA does both).
- **Overlay ownership:** layer 3 is the AF frame's layer and gets redrawn/cleared by `AF_AREA`. Drawing into it from another task races its lock (the semaphores are ARM calls: `blx` needed). The 2D engine and the shape renderer are indirect calls.
- **Cache:** if our overlay lands in the cached 32 MiB, it needs a clean. `mcr p15 DCCMVAC` is allowed by mkspec today (only `blx`, `bx` ≠ `lr`, literal loads and pc writes are banned), but **it's untested in a cave**.

### What a build of (A') would need (if the next digs succeed)
- **Sites:**
  1. a ≥ 5 Hz hook in a task that may block briefly. Candidates: force the LV overlay redraw of one item, or the `AF_AREA` loop. Not yet found.
  2. read the current LCD image layer: `bl FUN_9010ff98(1, 0)` → descriptor → address/pitch (**which field is which: open**)
  3. draw: either a bar with `FUN_901a8052` inside a `FUN_90110424`/`FUN_901104e2` lock of a bitmap layer, or text through a free overlay text widget (none known; the time field's 6 chars are taken)
- **Cave:** ~300–500 B of Thumb (fits in the free `0x90275400..0x90277000`, ~7 KiB).
- **RAM:** 0 B (stateless); 4–8 B for peak-hold (not available yet).
- **mkspec:** no change if every callee is Thumb (`FUN_9010ff98`, `FUN_90110424`, `FUN_901104e2`, `FUN_901a8052` are; witnesses exist). **A change is needed** (owner's decision) if it has to take the AF_AREA/OSD semaphore (ARM `0x9015e4b0`/`0x9015e4b8`), call the renderer vtable (indirect), or clean the cache through `+0x10`.

### Only the camera can tell
- whether stock **magnify works while recording** in movie LV (owner check, no firmware)
- the live LV path: whether `FUN_9010ff98(1, 0)`'s descriptor holds the live 640×424 frame, how often it changes, and its real format and pitch (needs a logging build, or more static digging into the display driver behind `FUN_9010cbe8`)
- CPU clock and load headroom while recording 50p at 64 Mbps
- whether a layer-3 draw from another task flickers against `AF_AREA`, and whether HDMI shows it

**Owner's decision (2026-12-01): parked.** No further digs for now. If it's resumed, start with (A'): the layer-0 descriptor fields behind `FUN_9010ff98(1, 0)` and a ≥ 5 Hz hook.

## 2026-12-01: every build flashed, build READMEs and README updated

- **Owner's report (2026-12-01):** every build in `fw/out/` has been flashed onto the camera at some point.
- **Camera results, unchanged:**
  - **Proven:** `hq64mbps`, `long-titles` (tests 1–3), `xl-titles` (`520m05s`), `xl-titles-hour` (`8h40m`), `xl-titles-hourauto` (works, ~1 s lag at start/stop)
  - **No results of their own:** `hq64-titles`, `co64b-titles-normal` (its v2b fix is proven through `long-titles`)
  - **Known bad:** `co64-titles` and `co64-titles-normal` have the co64 write bug, camera-confirmed on `DVC_3944.MOV`. Being flashed doesn't change that: clips over 4 GiB recorded on them get a broken `co64` table.
  - **Obsolete:** `hq64-cap8`; its 8:00 stop wasn't checked.
- **Current camera firmware:** `xl-titles-hourauto`, the newest build (confirmed by the owner, 2026-12-01).
- **Build READMEs (`fw/out/*/README.md`, 9 of 10):**
  - status lines now say flashed, with what was or wasn't shown on the camera
  - the bugged and obsolete builds say "don't flash again" / "don't use"
  - stale "on the camera now" / "very likely" wording is removed
  - the `h`-glyph and recording-detection open points are marked resolved
  - `hq64mbps` was already accurate
- **`README.md`:**
  - the builds table matches the above
  - the bugged builds are labelled co64 **v2a** (was "v1", which was never built as a package)
  - the AI disclosure is reworded at the owner's request: "AI has been used to generate code and documentation", without the list of areas
- **Git:** pulled the owner's upstream commit `ef86d0d` ("Tested on Arch Linux (btw)") first; fast-forward, no conflicts. Nothing committed.
- **Sync pass, same day:**
  - `notes/handover.md`: current state, builds table, the spec table (+ `hour`, `hourauto`), sources (+ `hourfield.S`, `hourauto.S`), next steps (elapsed counter done, focus peaking parked, `xl-titles` test-plan items still unreported) and the findings index
  - `README.md`: a note that the specs' and `.S` headers' "NOT camera-tested" texts are build-time snapshots
  - **Left unchanged on purpose:** the `.S` headers and spec notes. Every pinned spec records its source's sha256, so editing them would break that link. The older dated sections of this log stay as written (history).

## 2026-12-02: USB debug view feasibility (read-only)

Goal (owner, 2026-12-02): a small read-only debug view into the camera over the USB cable from the Arch machine — see live camera state (LV buffers, recording state, elapsed time, …) without a flash per question. Nothing built or patched; read-only static analysis of B. Scratch: inline `python3 -I -` heredocs over `scratch/thumbdis.py`, `blscan.py`, `litscan.py`.

Two sub-questions — the log shell's RAM input buffer `0x1011ce74` (Q5), and the T-Kernel `DEBUGMODE` / `ConsDrvEnable` default values (Q6) — were analysed in a separate session; see `logshell-session-handover.txt` in the repo root. They are **not reproduced here**. A command-by-command trace of this session's own work is in `usb-debug-verbose-trace.txt` (repo root).

### Verdict (ranked by value / risk)
| Option | Verdict | Confidence |
|---|---|---|
| **1. Read-only RAM peek as a new Nikon vendor PTP opcode** (`0x90d0`), read from Arch with pyusb raw PTP | **Best. Feasible now.** ~300–400 B cave, 0 RAM, no mkspec rule change. Risk low-medium: a RAM-only read; a bad address faults the PTP task and needs a battery pull, so the address guard is essential | medium-high on the design, blockers are camera-only |
| **2. Reuse the stock log shell** (`memdump`, `logdump`) | **Not a no-patch route.** `logfsave`/`logtime` are null handlers; `memdump` works but the console input is the UART line editor and output is most likely UART too. Only the `0x1011ce74` trace (separate session) could change this | medium-high |
| **3. Full interactive shell / writes / calls** | Longer, higher risk, needs mkspec changes. Later | — |
| **4. UART / JTAG on the board** | Out of scope (opens the camera). Firmware confirms a T-Kernel serial console + T-Monitor exist (`DEBUGPORT`, `SWI #4`), so the hardware route is real but needs board access | medium |

### Q1: PTP dispatcher (high)
- **Six operation tables** at `0x9103e3c8..0x9103f954`, pointed to by one literal pool at `0x90105634`. **28-byte entries**: `{u16 opcode, u16 data-in flag, u32 propdata ptr, u32 reserved, u32 data-out fn, u32 prepare fn, u32 reset fn}`. 191 opcodes total. All handler pointers are **Thumb** (bit 0 set).
- **Lookup `FUN_9010564c`**: six range-classifiers (`FUN_90116436` 0x1xxx; `FUN_901164ba` generic 0x9xxx; `FUN_90116456` 0xfxxx/0x9cxx; `FUN_901164a0` 0x90e8–0x90ff & 0x935x; `FUN_90116486` 0x9407–0x940a & 0x9509–0x950f; `FUN_90116446` 0x92e0–0x92ff) pick the table, then `FUN_901055b8` linear-searches it. Results cached at `0x1040a298`.
- **Executor `FUN_90105740`**: looks up, checks the connection class vs `0x100c311c+8`, runs prepare/execute. **Unknown opcode → NULL entry → clean `OperationNotSupported` 0x2005 at `0x901057f8`.** That NULL path is the natural hook site.
- Command container at `0x10399b18`; params at `+0xc`.
- **USB and Wi-Fi share this dispatcher** (medium-high): the entry is `PtpCommandService` (`0x91101f43`), reached by the USB task (`PTPCMD_` service loop `0x900a8640..`) and by the wireless block's PTP/IP. **A peek op must refuse the Wi-Fi path.**

### Q2: data-in phase (high)
- A GET handler takes the shared comms buffer via `bl FUN_901ac3ba` (returns `[0x100c311c+4] + 0xc`; capacity from `FUN_901ac3c8` = `0x80000`, so payload ≤ ~`0x7FFF4`).
- It fills the buffer with the **CPU**, then `bl FUN_901ac560(container, buf+0xc, len, retcode)` sends it. `FUN_901ac560` asserts `r1 == buf+0xc`, i.e. it only sends the shared buffer — **no DMA from arbitrary addresses**, so the MMU cache/alias concerns don't touch the send.
- `FUN_901ac3ba`, `FUN_901ac560`, `FUN_901ac4d2` are all **Thumb, bl-callable, witnessed by stock code**.

### Q3: response (high)
- `FUN_901ac4d2(container, respcode, nparam, params*, mode)`. `mode 2` emits an empty data phase then the response code — the stock way a GET refuses. A peek can answer a bad/forbidden address with an error code instead of crashing.

### Q4: a free opcode (high)
- Enumerated all six tables: 94 opcodes used in `0x9xxx`. Free runs that still route to the main vendor table t1 (`0x9103e5f8`): **`0x90d0–0x90e7`**, `0x9208`, `0x920d–0x921f`, `0x9411–0x941f`, `0x9806–0x981f`.
- **Pick `0x90d0`**: routes to t1 via the generic-0x9xxx classifier, absent from every table (stock → NotSupported), in a run this firmware doesn't implement. **Confirm off-firmware** that libgphoto2's ptp2 driver never emits it (it sends standard ops + a few known Nikon ones like `0x90c7`); check against its opcode list and a connect capture.

### Q5: log shell (partial — the input buffer trace is in the separate session)
- 12 commands in a ROM name table at `0x91165b0a`, with a parallel handler table and an arg-count table (values read from the ROM data image):

  | # | Command | Args | Handler |
  |---|---|---|---|
  | 0 | `help` | 0 | `0x9009bc8d` |
  | 1 | `opthelp` | 0 | `0x9009bc8f` |
  | 2 | `logdump` | 1 | `0x900d197b` |
  | 3 | `loglevelallchg` | 2 | `0x9009bcb7` |
  | 4 | `loglevelbchg` | 3 | `0x9009bdab` |
  | 5 | `loglevelchg` | 3 | `0x9009bdcf` |
  | 6 | `logoutputchg` | 1 | `0x9009bde7` |
  | 7 | `memdump` | 1 | `0x9009bf59` |
  | 8 | `logdirect` | 1 | `0x9009bdff` |
  | 9 | `loglevelxchg` | 3 | `0x9009bd81` |
  | 10 | `logfsave` | 3 | **0 (none)** |
  | 11 | `logtime` | 1 | **0 (none)** |

- **`logfsave` and `logtime` have NULL handlers** — listed but do nothing on this firmware. The "dump the log to the card" idea is dead.
- **`memdump` (`FUN_9009bf59`)** formats its address arg, **rejects anything `< 0x10000000`** (so it won't touch the low IO region), then `memcpy`s `0x200` B (`FUN_901b25e4`) and prints them. A working read-only RAM peek already in ROM — but reachable only through the shell's line input.
- **`DebugSrv` task** (entry `0x900236a5`, 4 KiB stack) is created **unconditionally at boot** by init-table entry `0x9116455c` → `FUN_900209d0`, which pulls priority/stack from task-config slot `0x26`. The console line editor is `FUN_900301fc` (UART-fed, via the RAM-resident vector at `0x1002f2d0`); the RAM-buffer-fed sibling is `FUN_900302b0`. Whether that path/console is enabled by default is the Q6 config question (separate session).

### Q7: cave budget + mkspec rules (option 1)
- **One site**: the NULL-entry path (~`0x901057f8`): if opcode == `0x90d0`, run our handler; else fall through to stock NotSupported.
- **Handler**: read addr+len from container `+0xc` → **range-validate** → hand-rolled copy loop (ldr/str) into `buf+0xc` → `bl FUN_901ac560` → `bl FUN_901ac4d2`.
- **Size** ~300–400 B Thumb, fits the free cave `0x90275400..0x90277000` (~7 KiB). **RAM 0 B** (stateless).
- **No mkspec rule change needed** if we (a) hand-roll the copy rather than call the `blx`-reached memcpy, and (b) build addresses/constants with `movw`/`movt`, not a literal pool. Only `bl` to the three witnessed Thumb PTP helpers.
- **Allow** `0x10000000–0x4fffffff` (phys RAM) + `0xc0000000–0xffffffff` (cached alias). **Refuse** IO (`0x98000000–0xafffffff`, `0xb80/0xbc0/0xbe0` MB units) and unmapped — a read there can have side effects or fault. `memdump`'s `≥0x10000000` test is the stock precedent.

### Q8: risks
- **Blocking the PTP task**: the handler runs in `PtpCommandService`; a capped copy is fine, but a **faulting address = data-abort → camera likely freezes, battery pull** (RAM-only, no lasting harm expected). The range guard is what prevents this.
- **Recording (64 Mbps / co64)**: a read-only peek is negligible CPU; only hard host polling would steal bus bandwidth mid-record. Keep reads small/rare while recording.
- **gphoto2 on connect**: OpenSession, GetDeviceInfo, GetStorageIDs, maybe object handles — will not send `0x90d0`.
- **If the hook faults**: data-abort in the PTP task → probable freeze → power cycle. Nothing flashed.

### Q9: host side (Arch)
- **Raw PTP over `pyusb`**: claim the interface, send a command container (type 1, opcode `0x90d0` + params), read the data phase (type 2), read the response (type 3). More control than python-gphoto2 for a custom vendor op.
- **Gotchas**: `gvfsd-gphoto2` auto-grabs the camera — stop it / `gio mount -u` first; udev permissions (Nikon VID/PID rule or `plugdev`, else root); detach the kernel driver before claiming; one PTP session at a time.

### Only the camera can tell
- that `0x90d0` is truly free in practice (gphoto2 never emits it on connect)
- that a peek handler returns data cleanly and that a guarded bad-address returns an error rather than freezing
- whether the Wi-Fi/PTP-IP path really shares the dispatcher (so the refuse-on-Wi-Fi guard is needed)

**Owner's decision: pending.** Nothing built. Best next step if resumed: option 1, the `0x90d0` peek, hooking the NotSupported path.

## 2026-12-03: USB debug view — implementation (option 1 built, read-only peek)

Owner said to implement it. The `0x90d0` peek is written, assembled and verified by `mkspec.py` (all checks pass). **Not flashed, not camera-tested.** Spec built to `tmp/usbpeek-build/` (the classifier blocked writing into `tools/patches/`; owner moves it when ready). Source of record below.

### Decision: option B (reuse the log shell over USB) is ruled out; option C/D (the peek) is the only real over-USB view
- The USB-reachable PTP text-command dispatcher is **`FUN_9026d3a8`** (command table RAM `0x100f478c`, 12-byte rows `{handler, name, help}`). It `strncmp`s the received command text against each row, calls the matched handler with the arg pointer, then **unconditionally replies `FUN_901ac4d2(sb, 0x2001, 0, 0, 0)`** — `Response_OK`, zero params, **no data phase**. Match or miss, same reply. So the shell's textual **output never returns over USB**; it goes to the log ring / UART. Injecting `debug <cmd>` over USB runs commands **blind**.
- Corroboration: `logEnable` (`0x100a1fa4`) is written only by `logoutputchg` (`FUN_900d1bc0`, sole caller `FUN_9009bde6`); `memdump` routes its bytes by that mode byte to the console (UART), not the PTP response.
- Therefore a real "see it over the USB cable" view needs a handler that itself emits a PTP data phase → the `0x90d0` peek (option 1/C). Used as **D**: have the host tail the firmware log ring (below) and read state words.

### Q6 answered: SYSCONF debug defaults (the open item from both prior sessions)
Self-describing descriptor table; **index array `0x9116a75c`**, entries at `0x902aa534+`, each a 20-byte block `[value, &name, lo, hi, &value]` where `+0xc` points back to the block's own value cell (so `value(key) = *(name_addr − 4)`; self-check `valptr == name−4` held for every debug key). Compiled-in boot defaults:

| key | value | | key | value |
|---|---|---|---|---|
| DEBUGMODE | **1** (on) | | TmConsEnable | **1** (on) |
| ConsDrvEnable | **1** (on) | | TmDebugPort | **0** |
| DEBUGPORT | **2** | | TmBaudRate | **115200** (`0x1c200`) |
| RsDrvEnable | **1** | | RSCARD_WAIT / POWER | 500 / 0 |

Also read: `RealMemEnd = 0x27ffffff` (entry 94) → real RAM is `0x10000000..0x27ffffff`. `115200` is independently confirmed in the ARM T-Monitor init literal pool at `0x910c365c`. Confidence **high** on the values, **medium-high** on "effective at boot unmodified" (no external SYSCONF text blob exists; the ARM init reads these cells directly; the parser's ROM→RAM copy was not traced). **Consequence:** `DEBUGMODE=1 + ConsDrvEnable=1 + TmConsEnable=1` means the **UART debug console + full log shell are live at boot with no patch** — the owner's hardware route (open camera, wire the debug UART @115200 8N1) is confirmed *stock*. USB-only injection still needs `logEnable==2`, which SYSCONF does not set.

### What was built
- **`tools/cave/d7200_0104_usbpeek.S`** — the patch source. One site: the executor `FUN_90105740` NotSupported block at **`0x901057f8`** (12 B, orig `002342f205011a460095ede7`), reached only by the `beq` at `0x90105760` when opcode lookup returns 0. Replaced with `b.w peek_entry` + nops.
  - Hook register state: `r4`=opcode, `r6`=command container (`0x10399b18`), `r5`=0, `[sp,#0]`=executor scratch slot (the FUN_901ac4d2 5th-arg slot).
  - **`peek_entry`** (cave `0x90275000`, 170 B): `cmp r4,#0x90d0`; if not ours → replay stock `0x2005` and `return 0` (identical to stock for every other opcode). If ours → `addr=[r6+0xc]`, `len=[r6+0x10]`; require `0x10000000 ≤ addr < 0x28000000`; clamp `len` to region-end and to `CAP=0x7fff4`; reject (`Invalid_Parameter 0x201d`, no data) if out-of-range or len 0; `dest=FUN_901ac3ba()`; `memcpy(dest,addr,len)` via `FUN_9016f982`; `FUN_901ac560(r6,dest,len,-1)` (data phase); reply `0x2001` (or `0x2007` on send-fail); `return 1`. Returns via the stock epilogue `pop.w {r2,r3,r4,r5,r6,r7,r8,r9,r10,r11,r12,pc}` — frame intact.
  - Idiom copied verbatim from model bulk GET handler `FUN_9021b002`. FW helpers (each witnessed by a stock call): `FUN_9016f982`@`900fe0d6`, `FUN_901ac3ba`@`9021b008`, `FUN_901ac560`@`9021b048`, `FUN_901ac4d2`@`901057e2`.
- **Verification** (`mkspec.py --check-only`, all PASS): assembles, no relocations; orig bytes match; 4 FW helpers witnessed; cave 170/12288 B, stock zero; 1 site; no stock branch lands inside the site (the `beq`→site-start is allowed); decodes fully; no literal loads/blx/computed jumps.
- **`tools/usbpeek.py`** — host raw-PTP-over-USB client (needs `pyusb`). `info` (connectivity), `peek ADDR LEN [-o FILE]`. Chunks reads at `0x8000`, parses data/response containers. Compiles; **untested vs hardware** — first run may need a small USB-framing tweak.
- Cave choice: standalone patch uses `0x90275000..0x90278000` (12 KiB zero pad before the L1 page table at `0x90278000`, verified all-zero). If combined with co64/titles later, rebase the cave to avoid their ranges.

### Loose ends resolved (2026-12-03)
- **Log ring (for the live "what's it doing" tail):** base **`0x100f5a74`**, `0x800` slots × `0x40` B = `0x20000`; staging/second buffer `0x10115a74`. Drainer `FUN_900d10f2`, logctl struct **`0x100a1bb0`**: `logctl[0]` = write index (head), `logctl[2]` = read index (tail), free-running counters, slot = `base + (idx & 0x7ff)*0x40`. Each 0x40-B slot holds a level byte + hex + sprintf'd message (producer notes, prior session). **Host tail:** `peek32(0x100a1bb0)` for the head, track last-read index, peek the new slots. (The ring only fills if the relevant log levels are enabled — `loglevel*` — not yet characterised; state-word peeks work regardless.)
- **Q4 — `0x90d0` is free in practice (confirmed):** fetched libgphoto2 `camlibs/ptp2/ptp.h` (master). Nikon ops run `0x90C0`→`0x90CF` (`…GetPicCtrlCapability`) then jump to `0x90E0` (`GetDevicePTPIPInfo`). **`0x90D0` is defined nowhere** → gphoto2/gvfs never emit it.
- **DEBUGPORT physical mapping (partial):** `DEBUGPORT=2` / `TmDebugPort=0` are *port indices*. The ARM T-Monitor/console init at `0x910c3550` reads them via SYSCONF getter `0x910c8268`, loads baud `0x1c200`, and opens the UART through a serial-driver **registry**: `FUN_910c8280` → `0x910ed7a0` (open, handle `0x100a1d60`) + `0x910d641c` (configure, 8N1). The concrete Expeed UART register base and physical test-pads for port 2 sit one layer down in that registry — **open hardware question**, needs board-level tracing; not needed for the USB peek.

### Risks / caveats (unchanged, restated)
- A read that faults → data-abort in `PtpCommandService` → camera freeze → battery pull (RAM-only, nothing flashed). The range guard prevents this for in-range reads; there are no known holes in `0x10000000..0x27ffffff` (RealMemEnd).
- **Wi-Fi:** the opcode is reachable by any PTP peer on the active session; the body cannot distinguish USB tether from PTP-IP here, so a paired Wi-Fi client could also issue it. Mitigate by not enabling Wi-Fi while peeking (or add an "arm" nonce param later).
- Read-only: the handler never writes camera memory.

### Bring-up checklist (owner's steps; never flashed here)
1. `pip install pyusb`, install libusb, add a udev rule.
2. Move the spec from `tmp/usbpeek-build/D7200_0104_usbpeek.json` into `tools/patches/` (or regenerate with `mkspec.py --out`).
3. `python3 -I tools/nkfw.py build …` → patched package.
4. Flash (owner). 5. Stop `gvfsd-gphoto2`; `python3 -I tools/usbpeek.py info`; then `peek 0x10000000 256`; then `peek 0x100f5a74 0x20000` (log ring).

### Still camera-only to confirm
- `0x90d0` returns data cleanly; a guarded bad address returns `0x201d` rather than freezing; the host container framing in `usbpeek.py` is correct; whether the log ring is actively written at stock log levels.

## 2026-12-03: usbpeek over Wi-Fi (PTP-IP), persistent-session REPL, the peek's RAM window

Host-tool work only; the firmware patch above is unchanged, nothing committed/pushed/flashed. The prior same-day entry's "USB-only / untested vs hardware" note on `tools/usbpeek.py` is superseded below.

### Transport: the tool now speaks PTP-IP over Wi-Fi, and the peek is camera-proven (per the session handover)
- `tools/usbpeek.py` gained `class PtpIpSession(host="192.168.1.1", port=15740, hostname=…, iface=None)`: two TCP sockets (command then event) to port `15740`, `SO_BINDTODEVICE(iface)` when `--iface` is set. CLI flags `--wifi [HOST[:PORT]]`, `--iface NAME`. The USB path (`pyusb`) still exists.
- **Camera-proven over Wi-Fi** (handover `persistent-session-handover.txt`, not re-verified here): `peek 0x10000000` returned live ARM reset-vector code, so the WMA wireless co-processor *does* forward vendor op `0x90d0` to the body. Working command: `python3 -I tools/usbpeek.py --wifi 192.168.1.1 --iface wlp62s0 info`. The laptop has two NICs on `192.168.1.0/24`, so `--iface wlp62s0` is **required** or traffic leaks out ethernet; a VPN hijacks the route ("no route to host").
- Teardown invariant (kept): `main()` wraps work in try/except/finally and **always** `cam.close(hard=…)` — `PtpError`→graceful close, `OSError`→hard (TCP RST via `SO_LINGER 0`), `KeyboardInterrupt`→graceful. A left-open session wedges the camera's single PTP-IP slot (needs a Wi-Fi toggle or power cycle to recover).

### The peek's RAM window == the whole main DRAM: **384 MiB**
- Guarded range `0x10000000 .. 0x27FFFFFF` (handler) `= 0x18000000 = 402,653,184 B = 384 MiB`. The top equals `RealMemEnd` from SYSCONF (entry above), i.e. the peek window **is** physical RAM — nothing is fenced off from a read-only view.
- Mapped/understood today is only the low ~1 MiB (RAM map above: code `0x10000000`, data to `0x100a1a80 + 0x53d5c`, log ring `0x100f5a74`); everything from ~`0x10200000` to `0x27FFFFFF` is live heap / image & video buffers / framebuffers / stacks — readable but uncharted. A full dump is `384 MiB / CHUNK 0x8000 = 12,288` reads.
- **Two read caveats:** (1) `0x10000000..0x11FFFFFF` is write-back cached (the co64 stale-read band, see 2026-11-30 co64 notes), so a peek reads physical DRAM that can lag the CPU's D-cache; the non-cacheable band `0x12000000+` reads coherently, so "live" is truest at high addresses. (2) a peek is a snapshot chunked at `0x8000`, so a structure updating faster than the read can tear across a chunk boundary.
- **What it's for:** a live read-only debug view — watch state words/structs change while the camera runs (e.g. the recording writer-struct index arrays `0x3ed800`, logctl head `0x100a1bb0[0]`), validate the static Ghidra model against the running image, and chase the live-view framebuffer for the parked focus-peaking thread (address still unknown, somewhere in the uncharted upper region).

### Persistent-session mode: `repl` subcommand (host-side; built + verified offline this session, not camera-tested)
One PTP-IP/USB session, many ops, no reconnect churn — the right shape for a live debug view and a fix for back-to-back one-shots racing the camera's slow-to-free single slot.
- `python3 -I tools/usbpeek.py --wifi 192.168.1.1 --iface wlp62s0 repl`. Commands: `peek ADDR LEN [-o FILE]`, `log [-n N] [--all] [--min-level L]`, `info`, `help`, `quit`/`exit`/EOF. Reuses `cam.peek` / `cam.device_info` / `do_log` / `hexdump` verbatim; the only new code is the read-eval loop and the keepalive.
- **Per-op containment:** a `PtpError` (e.g. bad address → `Invalid_Parameter 0x201d`), a bad command line, or an unknown command prints and returns to the prompt. Only `quit`/EOF or a fatal `OSError` ends the session — `do_repl` deliberately does **not** catch `OSError`, so a dead link propagates to `main()`'s handler → hard close. Soft arg parsing via a `_SoftParser` (an `ArgumentParser` subclass whose `error`/`exit` raise `_ReplError` instead of calling `sys.exit`).
- **Keepalive (design option b):** new `PtpIpSession.keepalive()` non-blockingly drains the event socket via `select()` and replies **PONG (`14`) to any PING (`13`)** (added constants `PKT_PING, PKT_PONG = 13, 14`); called at the top of every loop iteration *and* on an idle timer (`--idle`, default `5 s`) while waiting at the prompt, so an idle session stays warm. `UsbSession` inherits a no-op `keepalive()`.
- **Verified offline:** AST syntax check, `--help` (repl + `--idle` present), and a fake-cam smoke test (no sockets) — info/peek work, bad-address/parse/unknown ops each stayed in the session, `quit` broke the loop, keepalive fired each iteration. **Not camera-tested.**
- **Still camera-only to confirm:** whether the body sends PING on `evt` and how long it tolerates an idle session (keepalive timing); clean teardown on `quit` and on Ctrl-C mid-peek (camera powers off = slot freed). If the camera never drops idle sessions, design option (a) "do nothing" would have sufficed and the PONG path simply drains nothing.

---

## 2026-12-03: focus peaking resumed — live-RAM hunt (camera) + static ISP/compositor confirmation

Resumes the parked 2026-12-01 study using the working Wi-Fi `usbpeek` bridge (nicknamed the **"debug bridge"** — nods to adb; no files renamed). Two legs: (1) a live RAM hunt over PTP-IP while the camera ran live view; (2) static re-analysis of the ISP and display-compositor code with the camera off. Scratch: `tmp/fp_*.bin` dumps; `tmp/q-fp-mipu.json` / `q-fp-disp.json` / `q-fp-hook.json` → `tmp/fp-mipu/`, `tmp/fp-disp/`, `tmp/fp-hook/`; LE-pointer scans done inline (no Ghidra). **Nothing built, patched, committed or flashed.**

### Leg 1 — live RAM hunt (camera on, PTP-IP)
Display layer **slot table at `0x101b6c88`**: 8 slots × `0x40` B, `slot = 0x101b6c88 + dev*0x100 + layer*0x40`. Per active slot: `+0x00/+0x04` packed u16 `(w,h)`; `+0x08` kind code (5 or 6); `+0x30` → `0x101b7688` (shared config/LUT struct); `+0x38` → a pointer into the uncached image band.

- **Output target = the RGBA overlay planes (confirmed).** Three `+0x38` buffers — `0x137add00`, `0x1343c900`, `0x13762d00` — are 640×480 (`0x01e00280`: w `0x280`=640, h `0x1e0`=480) and read back blank RGBA (`00 00 00 FF`). dev1 L3 dims `0x04380780` = 1920×1080 = the HDMI overlay. (2026-12-01 measured the LCD *image* layer at 640×424; the overlay plane reads 640×480 — the extra rows are likely guard/pad. Not reconciled.)
- **The only live signal peek can see is a single non-cached `s16` plane at `0x13308000`–`0x1334c030` (~272 KiB), multi-buffered** (ping-pong; the live address hopped from `0x132c0000`). Found by fingerprinting RAM windows twice in one session and diffing — only continuously-DMA'd buffers change. Values are small, signed, locally smooth.
- **Negative result — that `s16` plane is NOT a usable focus/edge signal.** Controlled test, exposure locked (M, 1/25, f/2, ISO 500, Auto-ISO off, manual focus), `peek 0x13308000 0x44000`:

  | capture | RMS | %\|v\|>64 | max |
  |---|---|---|---|
  | sharp (`fp_sharp.bin`) | 65.62 | 30.3 % | 327 |
  | full blur (`fp_blur.bin`) | 59.07 | 27.0 % | 281 |
  | ratio blur/sharp | **0.90** | — | — |

  A true edge map should crater (2–5×) on full defocus; a ~10 % nudge means a **focus-independent component (noise / an ISP transform) dominates**. The earlier "energy rises on defocus" was an exposure/gain confound, gone once locked. So this plane can't be thresholded for peaking.
- **Constraint (confirms the 2026-12-01 MMU note):** the display luma proper lives in the write-back-cached band `0x10000000`–`0x11FFFFFF`, so a host peek reads it **stale**. For the host that's a wall; for *in-camera* code it's a cache-invalidate, not a blocker.

### Leg 2 — static: the "edge" classes are ISP hardware config, not a readable focus map (hardens 2026-12-01 Q1)
Chased the `ImageCalc` C++ RTTI by scanning for LE pointers to the typeinfo name strings (camera-free). Name strings at `0x910b91b8+` (`N9ImageCalc11CMipuEdgeLvE` …); `__si_class_type_info` structs and vtables in `0x910b8ee0`–`0x910b9db8`.
- **Hierarchy:** `CMipuEdgeLv : CMipuEdge`, `CMipuEdgeStill : CMipuEdge`; `CMipuApertureEdge{Lv,Still} : CMipuApertureEdge`. Master pipeline objects **`CMipuMainLvBase`** / **`CMipuMainStillBase`** (typeinfo `0x910b8fd0` / `0x910b9068`, shared base `0x910b9130`), built by the **LV factory `FUN_90128a10`** / still factory `FUN_90128aa4`, each aggregating Edge + ApertureEdge + siblings at fixed sub-offsets.
- **Proof it's config, not compute:** the `CMipuEdgeLv` vtable methods (`0x9013ec7c`…`0x9013eca8`) disassemble to **constant-returning accessors** (`movs r0,#0/1/2/3; bx lr`; one returns `obj[+0x61]+3`). Shared vtable[0] `0x9013e15a` is a destructor chain, not an execute. So these objects hand fixed parameters (mode / gain / tap flags) to the EXPEED **MIPU** hardware edge/aperture stage (= Picture-Control *Sharpening*). **There is no software edge/contrast buffer to harvest, and no software per-LV-frame luma callback in ImageCalc.** This prunes option (A) (reuse the camera's own edge computation) for good — the 2026-12-01 Q1 hunch is now confirmed at instruction level.

### Leg 2 — static: where the per-frame hook + live buffer actually live (display compositor)
Xref'd the layer-update ops (callers = frame drivers), via `tmp/q-fp-disp.json`:
- **The per-layer pixel buffer pointer = `layerobj + 0x2c`** — confirmed in both `FUN_9011059c` and `FUN_901104e2` (`buf = *(byte**)(param_3+0x2c)`). The layer object is reached by `FUN_9010ff98(dev,layer) = [slot+8]`; its descriptor is built by `FUN_90110352`, whose shared kind code selects which fields copy (**kind 3** copies the full set incl. `+0x30` buffer, `+0x10/+0x14` dims and scale params → the live scaled-image layer; kinds 2/5 copy fewer). Open item: Leg 1 read a buffer at `slot+0x38` directly, while the ops read the descriptor field `layerobj+0x2c` — which maps to the on-screen live YUV is the correlation question.
- **Update ops:** `FUN_90110424` (lock/build) / `FUN_9011059c` / `FUN_901104e2` (commit variants); final commit `FUN_9011049e`; all post to the display driver (`FUN_9010f01e` → `FUN_9010cbe8`) and wait.
- **Per-frame LV hook candidates (callers of the update ops):** a GUI/compositor cluster under **`FUN_90175f32`** (→ `FUN_90175ad2`, `FUN_90175d2e`) and **`FUN_901767e6`** (→ `FUN_90175fd4`, `FUN_9017642a`), plus **`FUN_9006ac24`** (drives both `FUN_90110424` and `FUN_9011059c` — multi-layer). Which one fires per LV frame (vs on OSD change) is the next thing to pin, and is cheapest to settle by correlating these with camera peeks.

### Debug-bridge scope: can it read more (sensors / system info)?
Yes, in clean tiers (current op `0x90d0` = read-only RAM peek, guard `0x10000000..0x27FFFFFF`):
1. **Anything already in RAM needs no new opcode — only its address.** Log ring (`0x100f5a74`), logctl head (`0x100a1bb0`), SYSCONF cells, version strings, writer-struct counters, and any sensor value the firmware caches in RAM are peekable *now*. The gap is an address map, not capability.
2. **Structured getters (safe widening):** add read-only vendor ops that *call the camera's own getter functions* (shutter count, body/sensor temperature, battery, lens data) and return the result in a data phase — same shape as `0x90d0` but invoking stock Thumb accessors instead of `memcpy`. Low risk (uses the camera's own code), ~tens of bytes each; the 12 KiB cave has room.
3. **Live hardware registers (MMIO):** reading peripheral/sensor registers directly means relaxing the guard past `RealMemEnd` into IO space (`0x98000000+` strongly-ordered per the L1 map). Higher risk — some MMIO reads have side effects or fault; do it op-by-op with a fixed allow-list, never a wide range.
4. **Writing (poke) stays out of scope** — that's where bricking risk lives. Keep the bridge strictly read-only unless deliberately re-scoped.

### Publishing posture (owner decides)
This log and the specs describe addresses, structures and our own analysis **in our own words**; Nikon's binary and large verbatim decompiler dumps are deliberately kept out (the repo ships rebuildable specs + SHA pins, never Nikon's `.bin`). That is the lower-risk form for a public interoperability/repair repo. Writing this file publishes nothing — the public-facing decision stays with the owner. (Legal specifics are in the chat answer, and are general info, not legal advice.)

### Where this leaves focus peaking
Feature **(A')** shape is unchanged and now better evidenced: our own high-pass/Sobel on the live luma, in a per-frame compositor hook, OR'd into an RGBA overlay plane. **Firmly known:** output = the RGBA overlay planes; the edge stage is hardware (no free map); the live luma is cached (fine in-camera, a wall for the host). **Open, best closed with one camera-correlation session:** (a) which compositor caller is the per-LV-frame refresh, and (b) the exact live layer id / format / pitch at `layerobj+0x2c` (or `slot+0x38`).

## 2026-12-03: debug-bridge widening — Tier 1 proven (temperature + exposure pinned, host-fresh band)

Executed the Tier-1 plan from the section above: find sensor values already cached in RAM, resolve their addresses camera-free from the B block, then confirm live over the Wi-Fi debug bridge (op `0x90d0`, read-only peek). **No new opcode, no build, no patch, no commit, no flash — pure address-map work plus a read-only peek session.** Scratch: `tmp/q_sensors1.json`, `q_temp2.json`, `q_getters3.json`, `q_tempprim4.json`, `q_expo5.json` → their `tmp/*_out/` report dirs; LE-pointer values read directly from `fw/dec/D7200_0104/2_b1230_104.bin` (VA = file offset + `0x90020000`).

### Headline: the write-back-cached band `0x10xxxxxx` reads **host-fresh for slow telemetry words**
The focus-peaking leg (above) found `0x10000000`–`0x11FFFFFF` reads *stale* to the host for the display luma. **That caveat does not generalise.** In this session, peeks of exposure state in the same band tracked **live** LCD changes in real time: aperture `f/2 → f/22` and ISO `500 → 6400` both moved the expected words on the next peek. So the honest rule is now:
- **Slow scalar state the CPU writes (sensor telemetry, exposure/AF state) → host-fresh via peek.** Confirmed empirically, below.
- **Continuously DMA'd image buffers (the display luma) → may read stale.** The Leg-1 luma result still stands; it's a different beast (DMA producer, cache not in the host's view at read time).
- Mechanism not fully resolved (flush cadence vs. peek path); recorded as an empirical boundary, not a proven cache model. For *in-camera* code either way is a cache-invalidate, never a wall.

### Temperature — fully pinned (Tier 1)
Getter chain: `FUN_901468f6(out)` (registry-gated, see below) → `FUN_9003e590(ch, out)` which does a plain cached-struct read `*out = *(u16*)(base + ch*0x18 + 0x2a)`. Struct base (TempSrv, literal `DAT_9003e620`) = **`0x100abea8`**. So:

| sensor | channel | address | format |
|---|---|---|---|
| **DG** (digital/main) | 0 | **`0x100abed2`** | u16: bit15 sign · bits[14:8] °C integer · bits[7:0] fraction |
| **SZ** (sensor/imager) | 1 | **`0x100abeea`** | same |

Decode: `°C = int + (frac*100 >> 8)/100`. Live peek read **DG ≈ 32.7 °C, SZ ≈ 30.6 °C** — plausible real body/sensor temps. (`FUN_9019c0b4` prints these as `Temp SZ: %4d.%02d DG: %4d.%02d`, confirming the two-channel split and the `frac*100>>8` display scaling.)

### Exposure — fully pinned **and** decoded, confirmed against the live LCD (Tier 1)
Getter `FUN_90146974` (registry-gated) reads 32-bit fields (low-16 signed) off the exposure struct returned by `FUN_9017464a` (`return DAT_9017496c`) = base **`0x10140ad4`**. Three fields validated by changing the dial and re-peeking:

| field | address | unit | live-confirmed values | decode |
|---|---|---|---|---|
| **Tv** (shutter) | **`0x10140ae0`** (base+0x0c) | 1/24 EV | 112 = 1/25 s | `t = 2^(−field/24)` s |
| **Av** (aperture) | **`0x10140ae8`** (base+0x14) | 1/24 EV | 48 = f/2, 216 = f/22 | `N = 2^(field/48)` |
| **Sv** (ISO) | **`0x10140af0`** (base+0x1c) | **1/96 EV** | 704 = ISO 500, 1056 = ISO 6400 | `ISO = 3.125·2^(field/96)` |

Note the deliberate quirk: Av/Tv are stored in 1/24 EV but **Sv in 1/96 EV** — verified both ways (f/2→48, f/22→216 fits 1/48 per f-stop i.e. 1/24 EV; ISO500→704, ISO6400→1056 fits 1/96 EV to the integer). The remaining fields at base `+0x04/+0x24/+0x2c/+0x34/+0x3c` are exposure-balance / meter-indicator words that move with *all* of aperture, shutter and ISO (the +/− exposure meter family); not individually decoded, not needed.

### AF — captured, not yet interpreted
Getter `FUN_9014694e` (registry-gated) reads `+0x00`/`+0x04` off `FUN_9017465c` (`return DAT_90174964 + 0xd8`) → AF struct base **`0x100a3fc0`** (`DAT_90174964` = `0x100a3ee8`). Live snapshot: `+0x00 = 0x000b8b6f`, `+0x04 = 0x89` (printed as `AF: %10d Avr: %10d`). Meaning TBD — best settled with the zoom-AF session (see below).

### The registry is the next mining seam
Each getter is gated by `FUN_901adb5c(id)`: **`0x41c` = exposure, `0x41d` = AF, `0x41e` = temperature** — a consecutive sensor-ID family. Nearby IDs are the cheapest lead for the still-cold values. **Still cold (no clean anchor yet):** shutter count; battery level/state; lens name / focal length (strings `FOCAL LENGTH`, `LensDriveInfo` exist but are reached table-base+index, zero direct pointers); orientation (`NikonMotionDetector`, `Rotation_0..2`, init `FUN_9008a84e`, untraced).

### Lens session — zoom-AF (18–140 mm, variable aperture): two aperture fields separated, AF encoder, focal length is table-derived
Follow-up peek session with the AF-S 18–140 mm f/3.5–5.6 zoom (DX 1.3× crop, Mode M, ISO 500, 1/25, Live View). Method = the same hold-everything/change-one/diff that found the exposure fields. Scratch: `tmp/lens_{18,35,140}mm_*.bin`, `tmp/stop_{f42,f63}_*.bin`. Read-only throughout; nothing built or flashed. The bridge dropped the PTP-IP connection twice mid-session (`connection closed by camera`, `no route to host`) — transient Wi-Fi, recovered by re-running the peek (each call reconnects).

- **Two distinct aperture fields, teased apart by the variable-aperture zoom:**

  | field | address | meaning | evidence |
  |---|---|---|---|
  | **working aperture** | `0x100a3f10` (low u16, lens struct at `DAT_90174964` base `0x100a3ee8`, `+0x28`) | the f-number the lens is *actually* at | follows the zoom clamp (18 mm f/3.5→88, 35 mm f/4.2→100, 140 mm f/5.6→120) **and** a manual stop-down at fixed focal (35 mm f/4.2→100, f/6.3→128) |
  | **dialed aperture** | `0x10140ae8` (exposure struct `+0x14`) | the value commanded on the dial | held at 88 (f/3.5) when the zoom auto-clamped the lens to f/5.6 at 140 mm; equals the working value only when the dialed f-number is actually achievable |

  Both are 1/24 EV, decode `N = 2^(field/48)`. Verified f-numbers: 48=f/2, 88=f/3.5, 100=f/4.2, 120=f/5.6, 128=f/6.3, 216=f/22. On a constant-aperture prime the two fields always agree; only the variable zoom separates them. For "true working f-number" peek `0x100a3f10`; for "what the user dialed" peek `0x10140ae8`.
- **AF focus-position encoder — live.** AF struct `0x100a3fc0 +0x00` swung on every refocus (697585 → 299257 → … across focus pulls); `+0x04` moved with it (57 → 19 → …). These are the live lens/AF-position words (printed by `FUN_9019c0b4` as `AF: %10d  Avr: %10d`). Raw counts, mapping to physical distance not yet derived.
- **Focal length is NOT a Tier-1 cached value.** No peekable word holds millimetres. The only field monotonic with zoom is `0x100a3ef0` (third byte) = **6 / 8 / 10** for 18 / 35 / 140 mm — evenly spaced *steps*, i.e. a coarse zoom-position code, not mm. This confirms the earlier static result (the `FOCAL LENGTH` string has no direct pointer): displayed focal length is **derived from lens ROM indexed by this zoom code + lens ID** → a **Tier-2 getter**, not a cache. Several other words (`+0x50/+0x54/+0x2c/+0x6c`) moved too but non-monotonically — they track **focus distance / lens extension** (changed on every refocus), not focal length; explicitly ruled out.
- **Tentative:** `0x100a3fac` = `0x01aa0280` (640×426) held constant across the whole session — consistent with the 1.3× DX live-view crop window; not independently confirmed.

### Status
Tier 1 fully delivers temperature + exposure (incl. both aperture senses) + AF focus-position as read-now values; the band-freshness result is the reusable win (slow telemetry is peekable host-side today, no opcode needed). Focal length and the other table-indexed values (lens name, shutter count, battery) are **Tier 2** — read-only vendor ops calling the camera's stock getters — the clean path if/when wanted. Nothing was built or flashed.

## 2026-12-03: focus peaking Q2 — `slot+0x38` is a static config base, not the live frame buffer (camera, read-only)

Closed the host-observable half of the 2026-12-03 "resumed" Q2 (live layer buffer) over the Wi-Fi debug bridge (op `0x90d0`, read-only peek). **Nothing built, patched, committed or flashed.** Scratch: `tmp/q2_slots_recon.bin`, `tmp/q2_burst_{1,2,6}.bin` (burst of 6 peeks; 3 dropped to transient `connection closed by camera`, recovered by re-running — same Wi-Fi flakiness noted in the lens session).

### Method
Peeked the display slot table `0x101b6c88` (`0x200` B = both devices, all 4 layers) once for recon, then 6× in rapid succession with the camera in movie live view, left untouched (steady frame refresh, no OSD change). Diffed `+0x38` (the image-band pointer) on every active slot across the good captures. Reconnect latency ≫ one 25–50p frame, so each peek samples an effectively random frame phase — a per-frame ping-pong buffer would show ≥2 distinct values across captures.

### Slot table, live-view snapshot (recon)
| slot | kind (`+0x08`) | dims (`+0x00`) | `+0x38` |
|---|---|---|---|
| dev0 L0 | 3 (full copy: buffer+dims+scale → live scaled-image layer) | 640×480 | `0x137add00` |
| dev0 L1 | 2 (bitmap, fewer fields) | 640×480 | `0x1343c900` |
| dev0 L3 | 6 (overlay/AF bitmap) | 640×480 | `0x13762d00` |
| dev1 L0 | 3 | 640×480 | `0x137add00` |
| dev1 L1 | 2 | 960×540 | `0x13568900` |
| dev1 L3 | 6 (HDMI overlay) | 1920×1080 | `0x137add00` |

- The slot `+0x08` field is the **descriptor-copy kind** (2/3/6), **not** the `[slot+8]` layerobj pointer: that layerobj is reached by `FUN_9010ff98`'s own address math, not from this table. (Reconciles an ambiguity in the resumed note.)

### Result — `slot+0x38` does not flip (confirmed)
Across the 3 good burst captures, **every `+0x38` held a single steady value — zero flips.** Plus three slots of *different* resolutions (640×480 / 960×540 / 1920×1080) all share `0x137add00`, which cannot be one real per-resolution framebuffer. Verdict:

> **`slot+0x38` is a static/default base pointer in the display config, NOT the live per-frame framebuffer.**

So, against the resumed note's framing, `slot+0x38` and the live buffer are **not the same**: `slot+0x38` = config; the live per-frame YUV is the `layerobj+0x30` field [**corrected** by the 2026-12-03 static dig below — earlier drafts said `+0x2c`, but `+0x2c` is the descriptor's back-pointer to the layerobj, not the buffer], and that luma sits in the write-back-cached `0x10xxxxxx` band → **reads stale to the host** (consistent with Leg 1 + the MMU map). The only host-visible continuously-DMA'd plane remains the `0x13308000` s16 already ruled out as a focus signal.

### Where this leaves Q2 / (A')
- **Host-observable half of Q2: closed.** Peek cannot watch the true live YUV flip (cached band), and `slot+0x38` is not it.
- **Remaining:** the live layer's exact **id / format / pitch** must come from the `layerobj` reached at frame time — a **read-only static dig, camera-free**, not more peeking. This is link-independent and dovetails with Q1 (the per-LV-frame compositor caller). (A') shape otherwise unchanged; in-camera code reads the cached luma with a cache-invalidate, never a wall. **→ Done in the next section (2026-12-03 static dig): buffer = `layerobj+0x30`, format/kind via ROM tables.**

## 2026-12-03: focus peaking Q2 — static dig closes the layerobj layout (camera-free, read-only)

Static disassembly of the `FUN_9010ff98 → FUN_9010f9da → FUN_90110352` chain in `fw/dec/D7200_0104/2_b1230_104.bin` (VA = file off + `0x90020000`). Authoritative instructions via `scratch/thumbdis.py` (literal-pool resolution); ROM tables + the `devmap` byte read directly from the B image. **Nothing built, patched, committed or flashed.** This closes the camera-free half of Q2 teed up directly above.

### Correction to the resumed/Q2 framing
"Live frame buffer = `layerobj+0x2c`" was a **misread** and is superseded. `FUN_90110352` sets `descriptor[0xb] = layerobj` (i.e. `descriptor+0x2c` = the descriptor's **back-pointer** to the layerobj). The commit funcs `FUN_9011059c`/`FUN_901104e2` read `*(descriptor+0x2c)` to *recover* the layerobj, then take its kind from `*layerobj`. **The live frame buffer pointer is `layerobj+0x30`** (copied to `descriptor+0x08` on image-kind layers).

### Slot-table math (from raw Thumb, not the decompiler)
- `FUN_9010ff98(dev, layer)` → `FUN_9010f9da(layer, dev)`; returns `[slot+0x08]`.
- `slot = 0x101b6c88 + devmap[dev]*0x100 + layer*0x40` (dev stride `0x100`, layer stride `0x40`; guards `layer<4`, `dev!=0`). Literals: `DAT_9010fd00 = 0x100ad020` (devmap), `DAT_9010fd08 = 0x101b6c88` (slot base).
- **`devmap` is ROM-backed, read statically:** VA `0x100ad020` ∈ RAM4_data (boots from ROM src `0x9116f920`, file off `0x114f920`) = `[0, 0, 1, 0, …]`. So **dev1 → block `0x101b6c88`, dev2 → block `0x101b6d88`**. The Q2 recon's "dev0/dev1" blocks are really **dev1/dev2** as the firmware indexes them.

### Descriptor builder `FUN_90110352(layer, layerobj, descriptor)` — fully decoded
- `fmt  = romFmtTbl[layerobj[1]]` → `descriptor+0x00`
- `kind = romKindTbl[layerobj[0]]` → `descriptor+0x04`
- **kind 3** (full image): `+0x08 = layerobj+0x30` (**buffer**); `+0x0c←+0x10`, `+0x10←+0x14` (dims); `+0x14←+0x20`, `+0x18←+0x28`, `+0x1c←+0x18`, `+0x20←+0x1c`, `+0x24←+0x24`, `+0x28←+0x2c` (scale/clip).
- **kind 2/5**: `+0x08 = layerobj+0x30` (**buffer**); `+0x0c←+0x10`, `+0x10←+0x14`, `+0x14←+0x20`, `+0x18←+0x28`.
- **overlay layers** (mode 2/3): no buffer; `+0x00 = romFmtTbl[layerobj[0]]`, `+0x08←+0x10`, `+0x0c←+0x14`, `+0x10←+0x18`, `+0x14←+0x1c`.
- always: `descriptor+0x2c = layerobj` (back-pointer).

### ROM decode tables (read from the B image)
- per-layer mode @ `0x902ccbbc` = `[0,1,2,3,5,6,4,0, 3,3,2,2,2,0,0,0]` (selects the builder branch per layer; 0/1 = image, 2/3 = overlay)
- kind table @ `0x902ccbcc` = `[3,3,6,5,2,0,1,0]`
- format table @ `0x902ccbe8` = `[0,1,2,0, 0x0004c800,0, 0x00096400,0, 0x0001d400,0]`

### Commit path confirms (`FUN_9011059c` / `FUN_901104e2`)
`layerobj = *(descriptor+0x2c)`; `kind = *layerobj`; `FUN_9010f01e(unit, mode, kind, layerobj, …)` posts to the display driver. So the **layerobj is the struct the compositor hands in at frame time** (register-threaded through `param_3`/the descriptor), **not** a value parked in the static `0x101b6c88` table — that table holds dims (`+0x00/+0x04`), a kind code (`+0x08`), shared-cfg (`+0x30`), and the static image-band base (`+0x38`, the field proven static in the Q2 peek above).

### Where this leaves (A')
- **The live buffer is reached off the register layerobj: `+0x30` = YUV base, `[0]`/`[1]` = kind/format indices into the ROM tables above, dims at `+0x10/+0x14`.** No fixed address to chase — a per-frame compositor hook holds the layerobj in a register.
- Favorable for (A'): a hook at `FUN_90110424`/`FUN_9011059c` sees the live layerobj every frame → buffer + dims + format all derivable there.
- **Loose end:** `FUN_9010ff98` returns `[slot+0x08]` and the lock derefs it only when it equals the caller's struct, yet the live peek showed `slot+0x08` = small kind codes → it behaves as a registration/validation sentinel when idle. Does not change the buffer-offset result; dovetails with Q1 (which caller fires per LV frame).

## 2026-12-04: focus peaking (A') — full-RAM peek, live plane render + focus test, MIPU pipeline ID

Session over the full-RAM debug bridge (op `0x90d0`, read-only; peek range widened to `0x10000000`–`0x27FFFFFF`). Camera in **DX movie live view**, aimed at a high-contrast target (Klipsch RP-600M II mid/bass driver — a bold circle, ideal for a focus signal). **Nothing built, patched, committed or flashed.** Scratch under `tmp/postflash/` (`live_*.bin`, `blur_*.bin`, `r_*/L_*/luma32_*.png`). This is the empirical counterpart to the 2026-12-03 static dig: it renders the actual host-visible planes and physically tests for a focus-correlated signal.

### Every host-visible compositor plane rendered (none is the live image)
Dumped each `slot+0x38` buffer at `0x96000` B and rendered under multiple dim/format guesses:

| buffer | slot / kind | rendered content | verdict |
|---|---|---|---|
| `0x1343c900` | dev1-L1, kind 2, 640×480 | **the OSD overlay** — mode icons, AF-S, face box, `1080 25p`, DX, `1/25 F4 ISO AUTO 4000`, Wi-Fi glyph | graphics/OSD, **visual proof kind 2 ≠ luma** |
| `0x137add00` | dev1/2-L0, kind 3, 640×480 | 4-byte-period vertical-stripe **mask pattern** (even byte 0, odd byte patterned) | static mask/config, **not pixels** |
| `0x13762d00` | dev1-L3, kind 6, 640×480 | speckle + horizontal banding; **byte-identical across two captures (0 bytes differ)** | 100% static |
| `0x13568900` | dev2-L1, kind 2, 960×540 | **all zeros** | inactive in this mode |

This is the **visual confirmation** of the 2026-12-03 result: `slot+0x38` is static config, not the live framebuffer. The kind-3 "scaled-image layer" base `0x137add00` renders as a *mask pattern*, not a photograph — so the live image is categorically **not** parked at any `slot+0x38`. The slot table was byte-identical in DX vs the earlier 1.3× state, so it is mode-independent config.

### `0x139e0000` — live, but per-frame stats, not a raster
A separate non-slot buffer flagged earlier as the only live `0x13`-band candidate. Peeked `0x96000` B twice (frames seconds apart):
- Only the **first 32 KB** is live (block 0 changes ~95% of its bytes/frame); the remaining ~568 KB is static.
- Banding sits at the same relative position under **every** reshape width → structure is periodic in the **byte stream**, not tied to any image width → **record-structured** (per-frame histogram / metering / AF-zone sums), not a 2-D raster.
- **Focus test (the decisive one):** captured sharp, then hard-defocused at the same framing (a cat photobomb mid-test was discarded and the blur re-grabbed). Aggregate energy on the live 32 KB was **unchanged** — `highfreq(|Δ|)` 67.4 (sharp) vs 67.5 (blur), mean/`%>128` flat. A luma or edge map **must** lose high-frequency energy when defocused; this does not. → **not a focus signal.**

### Verdict for (A')
**No host-peekable luma or focus-correlated edge framebuffer exists in DRAM.** Every host-visible `0x13xxxxxx` plane is OSD/graphics/mask; the one live `0x13`-band buffer is metering stats. This **reinforces** the 2026-12-03 model rather than competing with it:

> The live YUV rides `layerobj+0x30` in the **write-back-cached `0x10xxxxxx` band**, which **reads stale to the host peek** (no cache-invalidate on the bridge path). So the host bridge structurally *cannot* watch the live frame — but **in-camera patch code can**, by reading `layerobj+0x30` with a cache-invalidate at a per-LV-frame compositor hook (`FUN_90110424`/`FUN_9011059c`, Q1). (A') stays viable; it was never going to be driven from the host.

### MIPU/ISP pipeline identified (C++ RTTI strings, B image)
The LV image path is a **hardware MIPU ISP** exposed as C++ class names in the `ImageCalc` LV namespace — code configures HW registers (color matrices, gains; e.g. `FUN_9110e836` writes coeffs via `FUN_9110f262(reg,&vals,n)`, `1.0f=0x3f800000`), it does **not** process pixels in DRAM:

`CMipuDebayerLv` → `CMipuColorLv` → `CMipuNRLv`/`CSFltNRLv` → `CMipuEdgeLv`/`CMipuApertureEdgeLv` → `CMipuMainLv`/`CImageCalcMainLv`.

String VAs: `0x910b91b8` CMipuEdgeLv · `0x910b91d2` CMipuMainLv · `0x910b923a` CMipuColorLv · `0x910b9317` CMipuDebayerLv · `0x910b943d` CImageCalcMainLv · `0x910b95da` CMipuApertureEdgeLv · `0x910b978c` CMipuNRLv · `0x910b97e8` CSFltNRLv · `0x910b96b1` CInitLv.

### Compositor plane programmer (from prior static dig this session)
- `FUN_91107a68(cfg)` — generic plane programmer. HW plane descriptor base `DAT_91107e6c = 0x100a8ae8`; writes buffer ptr at `+0x28` (= `0x100a8b10`), geometry `+0x34..+0x40`, format selector `+0x2c/+0x30`. **This descriptor drove the OSD plane** (confirmed by the `0x1343c900` render above), i.e. it is the *graphics* path.
- `FUN_91116398(cfg, bufdesc, …)` — plane-submit API; stores `bufdesc` into `cfg+0x454`, calls `FUN_91107a68`.
- `FUN_911163f0` — VSYNC flip; swaps double-buffer ptrs, pokes HW regs via `FUN_91108056(0x21,…)`/`FUN_911080ee(0x41,0)`.
- Live plane-config context pointer `DAT_9110eca8 = 0x100a8af8` (→ active plane object; `+0x454` buffer desc, `+0x58..0xa0` color matrix).

### Next (both camera-free, static)
1. **Video-layer descriptor trace.** `FUN_91107a68`/`0x100a8ae8` is the *graphics/OSD* descriptor. Find its **sibling that programs the image/video layer** — that pins where the live frame's source actually is (DRAM buffer in the cached band, or an on-chip ISP→display stream). This is the decisive unknown for whether in-camera luma read is a simple cache-invalidate load.
2. **MIPU edge stage.** Probe `CMipuApertureEdgeLv`/`CMipuEdgeLv` config for a DRAM output — if the hardware already writes an edge/sharpness map we can threshold+paint, (A') reuses it instead of a CPU Sobel.

## 2026-12-04 (cont.): commit-path hook site, compositor fixed-global chain, cache facts, debug-bridge v3 spec

Pure static dig over `fw/dec/D7200_0104/2_b1230_104.bin` (VA = file off + `0x90020000`), authoritative Thumb via `scratch/thumbdis.py` + capstone. **Nothing built, patched, committed or flashed.** This closes the three build-prerequisite items teed up above and pins a concrete, low-risk enhanced debug build.

### Commit function `FUN_9011059c` fully decoded → the image-only hook site
Register map: `r0/sl`=unit-selector, `r1/fp`=layer index, `r2/r7`=descriptor, `r3/r8`=param3. At `0x901105c6` `r5 = romModeTbl[layer]` (`modeTbl @ 0x902ccbbc`). Branches: mode 0/1 (**image**) → `0x901105e8`; mode 2/3 (overlay) → `0x901105f0`.

- **`0x901105e8` (image path, fires once per image-layer commit):** `fe6a ldr r6,[r7,#0x2c]` (r6 = layerobj = `*(desc+0x2c)`), then `96f800c0 ldrb.w ip,[r6]` (ip = kind index = `*layerobj`), then `00e0 b 0x901105f2`.
- The **clean hook** is to steal those 8 bytes (`0x901105e8..0x901105ef` = `fe6a 96f800c0 00e0`) → `b.w cave` + 2 nops; the cave replicates `ldr r6,[r7,#0x2c]` / `ldrb.w ip,[r6]`, does its work, then `b.w 0x901105f2`. This path is reached **only** for image layers (mode∈{0,1}), so no filtering is needed and overlay commits are untouched.
- Live regs at that PC: **r0 = layer index (live, used at `0x90110606`)** — must be preserved; r1/r2/r3 are dead-and-reassigned (clobberable, but a `push/pop {r0-r3}` around any scratch use is the zero-reasoning-risk choice). r6/ip must exit set (the original code consumes them downstream).
- From layerobj in the hook: buffer = `[r6+0x30]`, width = `ldrh [r6+0x10]`, height = `ldrh [r6+0x14]`, kind = `ip`, format index = `ldrb [r6+1]`.

### Compositor plane-submit uses a FIXED global (no register-only handle after all)
`FUN_91116398(cfg, bufdesc, …)` (plane-submit) and `FUN_911163f0`/`0x91116408` (VSYNC flip):
- **Fixed global `DAT = 0x100f07b4`**: `[0x100f07b4 + 8]` = the **active plane-config object** (`str r0,[r4,#8]` on submit); `[0x100f07b4 + 4]` = a ready flag.
- `[cfg + 0x454]` = that plane's **buffer descriptor** (`movw r2,#0x454; str r1,[r2,r0]`; restored on failure at `0x911163d6`).
- The flip (`0x91116408`) programs HW from a bufdesc-like object: `ldr r0,[r4,#0x14]; lsrs r2,r0,#6; str r2,[r8]` → **buffer base = `[obj+0x14]`, written to the HW DMA-base register as `base >> 6`** (64-byte-aligned). `[obj+0x28]` is the pending-flip flag, `[obj+0x1c]`/`[obj+0x24]` alternate sources.
- **Consequence:** the live frame's buffer address is reachable from a fixed global (`0x100f07bc → +0x454 → … +0x14`), *and* from the HW DMA-base register (readable as `reg<<6`). So a grab needs **no persistent writable scratch and no hook** — a stateless PTP op (or even a host-side peek-chase) can find the buffer. `0x100f07bc` holds *whichever* plane submitted last (OSD or image), so the host must verify kind, or read the image plane's own cfg object; pinning the image cfg object address is the one remaining trace (the OSD cfg was `0x100a8ae8`, live plane-config ctx `0x100a8af8`).

### Cache facts (authoritative, from ROM)
- Sole cache-maintenance-by-address op in the whole B image is one **`DCCMVAC` (clean) at `0x900201b0`** (`07ee3a3f mcr p15,0,r3,c7,c10,1`). **No `DCIMVAC`/`DCCIMVAC` (invalidate / clean+invalidate) by MVA exists to call.**
- Its loop (`0x900201ac`): `add r3,r0,r1,lsl#2 / mcr … / adds r1,#8 / cmp r1,r2 / blo`, closing `dsb sy` → **data cache line = 32 bytes (`0x20`)**.
- To read a DMA-filled (ISP→DRAM) buffer coherently the CPU must **invalidate** (not clean — clean would write stale CPU lines back over fresh DMA data). Since no ROM `DCIMVAC` exists, an in-camera read must **inline** `mcr p15,0,rX,c7,c6,1` stepping `0x20`, bracketed `dsb sy` … `dsb sy; isb sy`. mkspec permits `mcr`/`dsb`/`isb` (only `blx`, `bx`≠lr, literal loads, pc writes are banned) but it is **untested in a cave**. The LV buffer never being CPU-written makes invalidate-only safe. If the buffer instead lives in the uncached `0x12000000+` band (where big DMA pools sit, 2026-12-01 MMU note), **no cache op is needed at all** — plain reads are coherent. The debug op below settles which.

### Enhanced debug bridge v3 — spec (NOT built/flashed)
Design goal: smallest, lowest-risk flashable superset of v2 that lets the host (1) read HW registers and (2) read the cached DRAM band coherently, so we can find and dump the live frame **without** a per-frame hook or self-modifying scratch. All new ops are **stateless, read-only, and write only the PTP shared buffer + `[sp]`** — exactly v2's trust surface. v2 (op `0x90D0`) is left byte-for-byte intact; new ops are opt-in opcodes, so flashing v3 changes no existing behaviour.

- **`0x90D0` peek** — unchanged (RAM `0x10000000..0x27FFFFFF`, cached-band reads may be stale).
- **`0x90D1` peekio** — HW-register read. Allowlist `[0x08000000, 0x08010000)` (the compositor window incl. `0x08004000`), per-call len capped to `0x1000`, word-aligned `ldr`/`str` loop (not `memcpy`, to avoid bursts/unaligned on device memory). **Risk:** device reads can have side effects (clear-on-read/FIFO); window kept deliberately narrow; widening is a one-line constant change. This is the "read the hardware" capability — e.g. the compositor DMA-base register → `reg<<6` = the live buffer address, with certainty.
- **`0x90D2` peekc** — cached peek: same RAM range/clamp as `0x90D0`, but prepends an inline `DCIMVAC` invalidate over `[addr&~0x1f, addr+len)` (step `0x20`, `dsb`/`isb`) before the copy, so a write-back-cached DMA buffer reads coherently in-camera. **Experimental** (untested cave cache-op); invalidate-only is safe for ISP buffers the CPU never writes.

**Bring-up order (cheapest first):**
1. Host-only, **no new flash**: with v2, peek `0x100f07bc`, follow `+0x454` and `+0x14`, dump the pointed buffer. If it is in the uncached `0x12+` band it reads live → whole question closed with zero build.
2. If stale/garbage → flash v3, use `peekio` to read the compositor DMA-base reg (exact live address), then `peekc` to dump it coherently. That dump feeds `tmp/fp-validator/peak.py --luma` → proves (A') leg 1 (read live luma) end to end.
3. Persistent commit hook (`0x901105e8`, above) stays the fallback, needed only if the buffer proves reachable **solely** via the register-threaded layerobj — then the writable-scratch/cave-RW question must be solved first.

## 2026-12-04 (cont.): v3 flashed + camera session — peekio froze, peekc proven, no fixed-global video raster

**v3 was flashed by the owner** and the camera run live (DX movie LV, aimed at the Klipsch woofer). All reads here are real camera data over Wi-Fi/PTP-IP. Scratch in `tmp/postflash/`.

### `peekc` (0x90D2) — PROVEN on silicon; `peekio` (0x90D1) — FROZE the camera
- **`peekc` works.** Re-read a static buffer (`0x1343c900`, 0x200 B) with both `peek` and `peekc`: byte-identical, no fault, no stall. The inline `DCIMVAC` loop (`07ee360f mcr p15,0,r0,c7,c6,1`, `dsb`/`isb`) runs fine in a cave. The cache op is de-risked. `peekc` is the tool for reading cached DMA buffers coherently in-camera.
- **`peekio` froze the PTP task.** `peekio 0x08004000 0x200` never returned (>10 s timeout) and wedged the camera — recovered by a **battery pull** (no damage; read-only patch writes nothing). A plain CPU `ldr` from that compositor MMIO either faults, has a read-side-effect that stalls, or `0x08004000` is simply not a CPU-readable register. **Do not use `peekio` again** until the correct base + the specific readable register offsets are pinned statically (or drop the MMIO route). The narrow allowlist did not save it — the address itself is the hazard.

### No fixed-global DRAM holds the live video raster (decisive)
Chased every fixed global that could park the live frame; all point only at OSD/graphics:
- **Submit global `0x100f07b4`:** `+8 = 0xc3c47d70` is a recurring **handle/magic**, not a pointer (same value in `0x100a8ae8+0x10` and `0x100a8af8+0x00`). The earlier "`+8 → +0x454 → +0x14`" chase was built on a misread of this global's shape — there is no pointer to chase.
- **Compositor descriptors `0x100a8ae8` / `0x100a8af8`:** both currently describe the **OSD** — buffer `0x1343c900`, 640×480 (`+0x34/+0x38` or `+0x24/+0x28`), pitch `0x500 = 1280` (= 640×2).
- **Compositor plane array `0x102ec5b0`** (planes at `+0x30/+0x4c/+0x68/+0x84`, written per-frame by the builder around `0x9110ab7a`; submits via `FUN_91116398` @ `0x9110abd0`/`0x9110ac9e`, flip via `FUN_91116408` @ `0x9110ad5e`): **only plane 0 is active** = OSD `0x1343c900`, 640×480, pitch 1280, fmt 0x10. Planes 1–3 are empty (`0xffffffff`). (A list of 12 small pointers at `+0xa0`, `0x13c64040`/`0x13c65000` at 0x60 stride, are control blocks, not rasters.)
- **`FUN_9010f01e` (HW-post) parks nothing:** the `layerobj` (param 3) lives on its stack (`[sp,#0x64]`), is written back into (`strd …,[r0,#8]`) and threaded into the lower driver `FUN_9010cbe8(4, unit, kind, cmdstruct, …)`; it never stores `layerobj` or `layerobj+0x30` to a global. The buffer isn't even read here (only dims `+0x10/+0x14`).

**Conclusion:** the live video reaches the display as a **HW ISP→compositor stream and/or a buffer reachable only off the register-threaded `layerobj+0x30`** at the display-layer commit — never from a fixed DRAM address. A host peek-chase cannot reach it. The commit hook is therefore the only DRAM route, and it is also the decisive experiment: capture `layerobj+0x30`, `peekc` it, and see whether it is a real video raster (→ (A') via CPU Sobel) or a stream handle / tiny struct (→ (A') must tap the ISP/MIPU hardware).

### The writable-scratch blocker is SOLVED (no cave-RW gamble needed)
The firmware **debug log ring at `0x100f5a74`** (`0x800` slots × `0x40` = 128 KiB) is **idle** — `log` reports write index 0 (logging off), confirmed on the live camera. It is purpose-built **writable DRAM**. A commit hook can stash into it (well away from the control block `0x100a1bb0`), and the host reads it back with the proven `peek`. No write to the firmware `.text`/cave region, so the unresolved cave-RW/MMU question is sidestepped entirely.

### v4 commit-hook design (camera-free to build; NOT yet built/flashed)
- **Hook** the image-only commit path at **`0x901105e8`** (steal `ldr r6,[r7,#0x2c]; ldrb.w ip,[r6]; b 0x901105f2`, 8 B → `b.w cave` + nops; replicate in cave). Fires once per image-layer commit (mode∈{0,1}); overlay commits untouched. Preserve regs with `push/pop {r0-r3}` (r0 is live = layer index).
- **Stash** to the idle log ring: `{magic, ++framecount, layerobj, [layerobj+0x30]=buf, [layerobj+0x10]=width (u16), [layerobj+0x14]=height (u16), [layerobj]=kind, [layerobj+1]=fmt}`.
- **Flush:** the ring is in the write-back-cached `0x10` band, so after writing the stash the hook must **clean** those lines to DRAM (inline `DCCMVAC`, `mcr p15,0,rX,c7,c10,1`, 32-B step, `dsb sy` — the exact ROM form at `0x900201b0`) or the host `peek` reads stale. (`peekc`/invalidate is for the *read* side; the *writer* must clean.)
- **Use:** host `peek`s the stash → learns `buf`/dims/`framecount` (framecount proves it's live) → `peekc buf (width*height*2)` → the live frame → `tmp/fp-validator/peak.py --luma`. This is exactly (A') leg 1.

## 2026-12-04 (cont.): v4 flashed — the hook is SILENT in LV; FUN_9011059c is not the live-image path

v4 flashed and run live (DX movie LV, then still-photo LV) on an OCR-friendly target. Camera reads over Wi-Fi.

- **v4 confirmed running:** `peekc 0x10000000` returns live ARM reset code (`e92d401f stmdb sp!,{...}`); `peekio`/`0x90D1` returns `Operation_Not_Supported` (correctly dropped). The assembled hook is correct (verified in `tmp/dbgv4-build/co64.lst`: site `0x901105ea → b.w hook_entry`, `STASH=0x10115a00`, magic + stores + `DCCMVAC` + `b.w 0x901105f0`).
- **The stash never populates.** `stash` reads `magic=0 frame=0` in **both movie LV and photo LV**. The hook's first unconditional store (the magic) never runs ⇒ **`FUN_9011059c`'s mode∈{0,1} image path is never executed in live view.** The display task is alive (image + OSD on screen), so it drives the LV image a different way.
- **Corroborating:** (a) the compositor plane array `0x102ec5b0`, read in movie LV, had **only plane 0 = OSD** active; (b) the LV memory-manager object `0x101eb514` (the class-0x11 allocator state; buffer-pool pointers + the `+0x9c` mode byte) read in **photo LV** shows `+0x9c = 0` and **no high-DRAM frame-buffer pointer** (only two small cached control ptrs at `+0x78/+0x7c` = `0x10662ec8`/`0x106639a0`) — i.e. the big LV sub-pool isn't even carved in photo LV.

**Revised conclusion.** The 2026-12-03 static identification of `layerobj+0x30` via `FUN_9011059c` as "the per-LV-frame image commit" is **not the live-view path** (it may be a playback/HDMI/other-surface commit). The LV live image is composited by the **MIPU ISP → display hardware**, with its working buffer managed by the ISP/LV manager, not handed to the `FUN_9010ff98`/`FUN_9011059c` display-layer API per frame. So:
- The v4 hook, though mechanically correct, is on the **wrong function** for LV.
- No fixed global we've read (compositor planes, LV manager, descriptors) exposes a live video raster.

**Open options (no clear winner — needs a strategy call):**
1. **No-reflash DRAM hunt:** keep tracing the LV manager `0x101eb514` + the MIPU LV config for the ISP **output DMA buffer** address; if it lands in the uncached `0x12+` pool, a plain `peek` + a sharp/blur focus-differential confirms the luma — no more flashing. (Risk: the ISP output may never be a full CPU-readable raster.)
2. **Find the real per-LV-frame updater and re-hook (v5):** identify the function that actually runs each LV frame (candidates: the twin commit `FUN_901104e2`; the compositor submit `FUN_91116398`; the LV dispatcher `FUN_90146250`), hook its entry to stash every call's args, reflash. (Risk: another flash; may still find only a HW stream.)
3. **Accept HW-stream model → tap the ISP:** if the LV image is never a DRAM raster, (A') cannot CPU-Sobel a DRAM luma; it must read the MIPU **edge/aperture** stage output or program an ISP DMA tap — needs safe register access (the frozen `peekio` route, done properly) or an ISP-config hook.

### Decision + first finding on the ISP-tap route (chosen 2026-12-04)
Direction chosen: **accept the HW-stream model and tap the ISP.** First static step (camera-free) pinned the ISP access architecture and explains the `peekio` freeze:

- The MIPU/ISP is **not a flat register bank** — it is driven by a **DRAM command list**. `FUN_9110f262`/`FUN_9110f21e`/`FUN_9110f28c` build command words (headers `0x43000000`, `0x45000001`, `0x46000001`, `0x48000001`, `0xA0000000`; a 12-bit register id shifted into the word) and push them through `FUN_9110f1ee`, which appends to a DRAM buffer: `*( [0x100a8b64] + [0x100a8b6c]*4 ) = cmdword; [0x100a8b6c]++` (base `0x100a8b64`, write-index `0x100a8b6c`, capacity `0x100a8b68`; `FUN_9110f20a` is the overflow check → `FUN_9110b88c`). The ISP context root is `[0x100a8b6c]`-adjacent, pointer at `0x100a8b64`.
- **Why `peekio 0x08004000` froze:** that window is a command-FIFO / handshake block, not a readable register array. A blind CPU `ldr` there stalls the bus/PTP task. Flat MMIO reads of the ISP are the wrong model; **do not** retry `peekio` on it.
- **The opening for (A'):** the command buffer is ordinary **DRAM and is readable** with `peek`/`peekc`. If any ISP command carries a **DRAM destination address** (an output DMA target — an edge/aperture map or a processed-luma scratch), that address is a word in the command stream. Plan: read `[0x100a8b64]` (base) + `[0x100a8b68]`/`[0x100a8b6c]` (size), dump `[base .. base+idx*4]`, and scan the command words for RAM-range values (`0x10xxxxxx`–`0x27xxxxxx`) = candidate ISP output buffers; then `peek`/`peekc` those and focus-differential them. All camera-reads, no flash. If no DRAM output exists in the stream, the LV edge/image truly never lands in DRAM and (A') needs an ISP-config **hook** that redirects/copies a stage output to a DRAM buffer we allocate (a bigger patch).
- **Status:** control-word read (`0x100a8b60..`) not yet captured — the Wi-Fi link went flaky/timeouts after many sessions (camera likely slept / power-save); paused to avoid reconnect-churn. Resume: re-establish the link (the `ip route add 192.168.1.1/32 dev wlp62s0` host-route is needed each time the collision returns), then read the ISP command-buffer control words and dump the stream.

### 2026-12-04 (cont.): the ISP command buffer, read — and the DECISIVE result: LV image is a pure HW stream

Camera reconnected (host `/32` route re-added). Read the command-buffer control block live:
- `[0x100a8b64]` cmdbuf **base = `0x13c558c0`**, `[0x100a8b68]` cap = `0x800` words, `[0x100a8b6c]` write-idx = 0 (between batches; words still resident). Also `0x100a8b74 = 0x18000000` / `0x100a8b78 = 0x4000` (another ISP region).
- Dumped the 8 KiB stream. Decoded the format: `0x48` = **single-register write** (register id = word bits[23:12], value in the next word); `0x43`/`0x45`/`0x46`/`0x47` = block/other writes; top-byte `0xff` dominates (padding). The stream **embeds 8 DRAM addresses**, all uncached `0x14` band: `0x14237000`, `0x142be000`, and a cluster `0x14345000 / 0x14346100 / 0x14347200 / 0x14349400 / 0x1434b600 / 0x1434d440`.
- Sampled all 8: `0x14237000`/`0x142be000` = `0xff` padding; `0x1434b600`/`0x1434d440` = static LUTs (entropy ~4, **0/8192 changed** over an 8-read window); `0x14347200`/`0x14349400` = zero; `0x14345000`/`0x14346100` = sparse (mean ~175, entropy ~0.9). `0x14345000` showed a 17/2048 flicker over 8 reads (looked live) **but a clean sharp↔blur focus rack left it byte-identical** (sum unchanged to the byte) — the flicker was torn-read jitter, not frame content. **Not** an edge/focus map.

**DECISIVE focus-differential scan.** Strided the entire uncached guarded band `0x12000000..0x28000000` (1408 windows, 4 KiB each, 256 KiB stride) with plain `peek` (coherent in the uncached band), once sharp and once hard-defocused on the same high-contrast target. Result: **exactly one** window moved at all (`0x149c0000`, and *downward*, −1151 — exposure drift); **every other window byte-identical** between sharp and blur. No region of the 352 MB uncached band responds to focus.

**Conclusion — the LV live image/edge data never lands in a CPU-readable, focus-responsive DRAM raster.** Corroborated by: the v4 commit hook never firing in LV; the compositor plane array (`0x102ec5b0`) showing OSD-only; the LV manager (`0x101eb514`) holding no frame buffer; and the ISP command-buffer's referenced buffers all focus-static. The live view is an **ISP → scaler → LCD hardware stream**, configured by the DRAM command list but composited in silicon (line buffers / HW compositor) — it is not materialized as a full frame in DRAM. So (A') **cannot** CPU-Sobel a DRAM luma; it needs an ISP-level tap (see "(A') options A/B" below).

### SAFETY: `peekc` is ONLY for DMA/uncached buffers — never CPU-written cached RAM
A liveness scan with `peekc` across the **cached** band `0x10000000..0x11FFFFFF` (firmware's live code/data/heap) **wedged the camera**: rear display + top info LCD + lens VR froze, while the CPU and other tasks stayed responsive. Cause: `peekc` = `DCIMVAC` (**invalidate-only**) — it *discards* cache lines before reading. Over DMA buffers the CPU never writes, that is correct and coherent. Over **CPU-written** cached RAM it throws away dirty lines (pending writes), corrupting whatever task owned them. Recoverable by battery pull (RAM state only; flash untouched). **Rule: `peek` (plain) for cached-band reads — stale but harmless; `peekc` strictly for uncached/DMA regions.** The uncached focus scan used plain `peek` and was safe; the cached liveness scan should have too (or been skipped).

### (A') options A/B — the only remaining paths, both need a flash
With no DRAM raster to read, the live-peaking feature requires an ISP-level intervention:
- **Option A — edge-stage DRAM tap:** make the MIPU edge/aperture stage (`CMipuEdgeLv` / `CMipuApertureEdgeLv`) write (or copy) its output to a DRAM buffer we control, so the host can `peek` a real hardware edge map (and/or the CPU can threshold+paint it). Requires understanding the command-list register that sets a stage's output/DMA target.
- **Option B — in-HW peaking overlay:** reprogram the edge stage (or a compositor blend) to burn a peaking highlight directly onto the preview the LCD shows — no host read at all. Requires finding the stage's threshold/output-enable and a blend path to the display.
Both start from the same static work: map the `CMipuEdgeLv`/`CMipuApertureEdge` config functions (built by LV factory `FUN_90128a10`) to the specific command-list register ids they program, and find any that name a DRAM address or an output-enable/threshold.

## 2026-12-04 (cont.): BREAKTHROUGH — live frames over PTP-IP; (A') leg 1 SOLVED, zero flash

The DRAM hunt was chasing something the firmware will simply **hand us over the wire**. Nikon's WMU app shows remote live view on a phone over this same Wi-Fi/PTP-IP link, so the firmware exposes the standard live-view-image ops — and they work for us:

- **Sequence that works** (`tmp/lvfetch.py`, reuses `debugbridge.PtpIpSession`, no flash): `OpenSession` → **`StartLiveView` 0x9201** (resp OK) → poll **`DeviceReady` 0x90C8** until OK (2 polls ≈ 0.4 s) → **`GetLiveViewImg` 0x9203** (resp OK, loops fine) → **`EndLiveView` 0x9202** (restores the camera). Always `EndLiveView` in cleanup.
- **Payload:** `datalen` ~32–43 KB per frame = a **`0x180`-byte Nikon LV header** then a **JPEG** (`ff d8 … ff d9`) at offset `0x180`. Decoded SOF: **640×424**. The header carries AF-area/zoom/frame metadata (mine later).
- **Sequencing gotchas:** a *cold* `GetLiveViewImg` before `StartLiveView` returns Nikon vendor `0xA00B` (wrong state); `StartLiveView` flips the mirror + re-inits LV (looks/sounds like LV "turning off" — it is the remote-LV engine starting; mechanically identical to pressing the LV button) and **drops the PTP-IP session**, so the next op hit `Session_Not_Open` until the probe reconnects. `lvfetch.py` reconnects on a dropped session and polls `DeviceReady`, which fixed it.

**(A') leg 2 validated on real frames.** `tmp/fp-validator/peak.py` (int Sobel L1 `|Gx|+|Gy|` + threshold) over `lv_0.jpg`→luma: at `thr=380` only the strongest edge lit (0.12%); **`thr≈120` (2.9%)** cleanly traces the in-focus detail — Klipsch logo, woofer-cone rim, table edge (`magmax≈700`; dim 2am frame, so lower threshold suits; noise speckle in black areas → raise thr or pre-blur). Outputs: `tmp/postflash/peak_tuned.png` (and `peak_0..2.png`). **This is end-to-end focus peaking on genuine D7200 live data, host-side, no flash.**

### What this changes
- **Host-side peaking is essentially done** — `lvfetch.py` + the peak step need only wrapping into a grab-loop viewer (laptop/phone sees peaked LV over Wi-Fi). Caveat: WMU frame rate is modest; not the in-camera aid, but a real, usable tool and a complete proof of the algorithm.
- The earlier **HW-stream conclusion still holds for the *in-camera* overlay** (no CPU-readable DRAM raster for burning peaking onto the rear LCD) — but it no longer blocks a working peaking tool.
- **The in-camera overlay (owner's original goal, Rokinon-135 movie LV) is now de-risked:** the **`GetLiveViewImg` 0x9203 handler** internally reads the LV frame from DRAM to JPEG-encode it, so reversing that handler is the direct route to the in-camera LV buffer we couldn't find by scanning — and we now have validated frames + threshold to test an overlay against.

**Next-session fork:** (1) wrap `lvfetch.py` + peak into a live host-side peaking viewer (quick, no flash); or (2) reverse the `0x9203` handler → in-camera LV buffer → flash-based on-LCD overlay (the original goal).

## 2026-12-04 (cont.): fork (2) — the whole PTP-LV stack reversed, and a DECISIVE in-camera result

Chose fork (2): reverse `GetLiveViewImg` → find the in-camera LV buffer for a rear-LCD overlay. Used the pyghidra project (`ghidra/proj d7200_0104`) + capstone on `fw/dec/.../2_b1230_104.bin` (VA = file + 0x90020000, Thumb). Scratch + decomps under `tmp/lv9203/`.

### The PTP operation stack, fully mapped
- **Dispatch table @ VA `0x9103e684`**, 28-byte records: `+0x0` opcode, `+0x4` flag, `+0x10` shared pre-handler, `+0x14` unique main handler. Found by scanning for the `0x9201/02/03/90c8` opcode words (28-byte stride).
- Handlers: **`0x9201` StartLiveView → `0x9026128d`**, **`0x9202` EndLiveView → `0x902612f3`**, **`0x9203` GetLiveViewImg → `0x9026166b`** (entry `0x9026166a`), **`0x90c8` DeviceReady → `0x90260c53`**. Shared pre-handler `0x9026111b` gates on LV-running (`FUN_90137cb8`) and returns `0xa00b` when cold — matches the live cold-state code.
- **StartLiveView** is thin: it just spawns a background **LV task** (`FUN_900782f6(callback=0x90139ec7)`); the capture/encode loop lives in that task + the `0x90137xxx` state machine (state struct `DAT_90137e30 = 0x100caea4`).

### The GetLiveViewImg handler is a CONSUMER, not the capturer
`0x9026166a` logic: alloc PTP send buffer `r4` (`FUN_901ac3ba` → `*(0x100c311c+4)+0xc`); `memset(0x10422200,0,0x180)` (the LV **header** scratch); register JPEG dest `*(lv_struct+0xc78)=r4+0x180`; then **poll** `FUN_90078698` ("fresh frame?" = frame counter at `lv_struct+0xbe1`) up to 60×/10 ms; on ready, `FUN_90261384` fills the 0x180 header, `memcpy` header to `r4`, read `len=*(lv_struct+0xc7c)`, `send_data(r7, r4, len+0x180)`, respond `0x2001`.
- **`lv_struct @ 0x10422380`** (field map from `FUN_90261384`): `+0xc72` width, `+0xc74` height, `+0xc7c` JPEG length, `+0xc78` JPEG dest ptr, `+0xbe1` frame-ready counter, `+0x940..+0x946` AF-point array, `+0x5c/+0x5e` a second dim pair.
- The **producer** is a separate continuously-running pipeline; the GetLV handler never touches pixels. A JFIF/segment-container encoder (`FUN_90262066→FUN_90261d8c→FUN_90261cb2`, ctx `DAT_90262198 = 0x10423de0`) with a 26-entry metadata-provider registry (`DAT_9026edb8 = 0x910b6ab4`, tags `0xdc01..0xde9c`) builds the Nikon LV header TLVs; image planes come via `FUN_90217e82(1/2)` through a runtime object graph. **The YUV source is runtime-allocated, not a static constant** — so it can only be resolved live.

### Live pointer-walk + streaming scans (camera driven over PTP, plain `peek`, safe)
`tmp/lv9203/drivewalk.py`, `streamscan.py`, `grab.py`. Key live facts (PTP LV **actively streaming**, 640×360):
- **The LV JPEG output lands at `~0x180d5000`** (`jpeg_dest=0x180d500c`, `jpeg_len≈0x4400`) in the **uncached `0x18` band — CPU-readable**. The producer encodes straight into the PTP send buffer; `enc_ctx 0x10423de0`/`lv_struct 0x10423160` stay zero in this path (that container engine isn't the active encoder).
- **Streaming liveness scans** (read-twice-while-streaming, the raster must change from sensor noise): full uncached band `0x12..0x28` → **only two live regions**: the JPEG output (`~0x180d6000`), and a per-frame high-entropy block at **`0x139c9000..0x139e8000` (~128 KB)**. Grabbed `0x139c9000` and rendered as luma at 320/640/384/256 widths → **pure noise, no pictorial structure at any width** → it is ISP **statistics** (AF/AE), not the image.

### DECISIVE (now confirmed *during active streaming*, not just idle)
**There is no plain pictorial luma/YUV raster for the LV image anywhere in CPU-visible DRAM.** The LV image is CPU-readable *only* as the compressed **JPEG at `~0x180d5000`**. This upgrades the earlier idle-state HW-stream conclusion: even with the readable pipeline hot, no raster materializes. A flashed in-camera overlay therefore **cannot** Sobel a DRAM luma directly.

### The resulting in-camera overlay design (the viable path)
1. **Hook** the LV JPEG producer completion (frame-ready counter `lv_struct+0xbe1`), or the rear-LCD LV task's per-frame point.
2. **Luma** = decode the LV JPEG in-camera. Fast trick: pull only each 8×8 luma block's **DC coefficient** → a free ~80×45 luma (no IDCT) for coarse peaking; full-decode for fine. Firmware already has a JPEG decoder (playback).
3. **Sobel L1 → threshold** (validated `thr≈120`, see prior section) → peaking mask.
4. **Draw** the mask into the **OSD overlay plane** (the CPU-writable plane HW composites onto the rear LCD — same one AF points/grid use).

### Remaining RE targets (next session), with anchors
- **In-camera JPEG decoder entry** (playback path) — to turn the `~0x180d5000` JPEG (or a rear-LV equivalent) into luma.
- **OSD overlay plane** — writer + format + geometry; prior notes flagged the compositor plane array `0x102ec5b0` as OSD-only, which is exactly what we want to write into.
- Anchors already pinned: dispatch table `0x9103e684`; GetLV handler `0x9026166a`; `lv_struct 0x10422380` (`+0xbe1` hook, `+0xc78/c7c` JPEG ptr/len); JPEG buffer `~0x180d5000` (uncached, readable); ISP-stats buffer `0x139c9000`; LV state `0x100caea4`.
- Tooling: `tmp/lv9203/{disasm.py,reg.py,rd.py,drivewalk.py,streamscan.py,grab.py}` + decomp dumps `tmp/lv9203/c2..c5/decomp.c`. Reports via `ghidra/scripts/nkghidra.py report|insnscan ghidra/proj d7200_0104 <query.json> <out>`.
- Git note: this work's commit was fast-forwarded onto `main` (`4478624`) after PR #1 merged; `main` is clean and pushed.

### 2026-12-04 (cont.): OUTPUT SIDE SOLVED — the rear-LCD OSD overlay plane, found & confirmed
Peeked the compositor plane array `0x102ec5b0` (cached band, plain `peek`) and decoded the active plane descriptor:
- `+0x30 = 0x280` **width 640**, `+0x34 = 0x1e0` **height 480**, `+0x38 = 0xa00` **stride 2560**, `+0x3c = 0x20` **32 bpp** → 640×480 **ARGB**.
- **`+0x40 = 0x1343c900` = the OSD framebuffer pointer** (uncached `0x13` band, readable). `+0xa0..+0xbc` = eight **display-list** pointers (`0x13c62aa0…`, float coords) — the OSD is drawn as vector command lists that rasterize into the framebuffer.
- **CONFIRMED by grabbing the full 640×480×4 buffer and rendering** (`tmp/lv9203/osd_probe.py` → `osd_opaque.png`): it is **pixel-for-pixel the live rear LCD**. First grab = the Wi-Fi menu ("Network connection ON / Connected to smart device", crisp 640×480). Second grab after changing the screen = the **live-view shooting overlay** (M, 1/25, F3.5, ISO 2500, exposure meter, Wi-Fi icon). Nonzero density tracked the screen (52% menu → 3.5% sparse LV overlay).
- **Key for peaking:** the black regions of this plane are **transparent (alpha 0)** — HW composites the live image underneath. So a flashed patch writes ARGB peaking pixels into `0x1343c900` at the (currently-transparent) edge locations and they appear on the LCD **over** the live view. **This is the complete on-LCD output path — no ISP tap required for output.** (Write needs a flash; the debug bridge is read-only.)
- Curiosity to resolve: the LV info overlay rendered **doubled side-by-side** in the opaque dump while the menu was perfect at 640×480 — likely a half-width LV render or a capture tear; a format detail, doesn't change the plan.

### 2026-12-04 (cont.): the "doubling" SOLVED — OSD plane reconfigures ARGB8888 → RGB565 between modes
Re-ran the plane-descriptor scan (`tmp/lv9203/planes.py`) and compared the two grabs: the **same framebuffer `0x1343c900`** is described by **different format fields depending on screen mode** (the descriptor at `0x102ec5e0` is live-rewritten per mode):

| mode | width | height | stride | bpp | format |
|---|---|---|---|---|---|
| **menu** (first grab) | `0x280`=640 | `0x1e0`=480 | `0xa00`=2560 | `0x20`=32 | **ARGB8888** → rendered pixel-perfect |
| **live view** (second grab) | `0x280`=640 | `0x1e0`=480 | `0x500`=1280 | `0x10`=16 | **RGB565** → I read it as 32bpp ⇒ **doubled side-by-side** |

So the doubling was purely my decode bug: in LV the plane is **16-bit RGB565** (stride `0x500` = 640×2), and `osd_probe.py` reads it as 640×480×**4** → two display rows packed into each rendered row → the side-by-side artifact. Nothing wrong with the buffer.

- **Resolution note (owner's "the panel is higher-res than 480p, at least double"):** the OSD is **authored at 640×480** in *both* modes (the menu render is pixel-exact at 640×480, proving the authoring grid); the physical rear panel is higher-res and the compositor/scaler **upscales** the 640×480 OSD to it. For peaking this is a non-issue — we draw marks in the 640×480 OSD grid and the HW upscales them along with its own graphics. Map edge coords from LV-image space → the 640×480 OSD grid.
- **No second readable image-plane framebuffer** exists: the scan of the plane array (`0x102ec400..+0x600`) found only this one OSD plane (→ `0x1343c900`) plus its display-list / GUI-bitmap pointers. This re-confirms the LV *image* is a HW-composited layer with **no DRAM raster** — so output is this one OSD plane, and the luma source is still the open item.
- **RGB565 transparency for peaking:** RGB565 has no alpha, so in LV the plane composites by **color-key** (black `0x0000` = transparent, shows the live image through). ⇒ peaking patch writes **red `0xF800`** at edge pixels, leaves the rest **black** → classic red peaking over the live view. (In menu/ARGB mode transparency is true alpha=0; the LV path is the one that matters for the aid.)

**In-camera overlay scoreboard:** output plane ✅ (`0x1343c900`, **640×480, ARGB8888 in menu / RGB565 in LV**, confirmed = live LCD; black = transparent; panel upscales) · luma source ⬜ (LV JPEG when PTP-driven, or movie-encoder/ISP for standalone) · per-frame hook ⬜ (`lv_struct+0xbe1` candidate). Tooling: `tmp/lv9203/osd.py`, `osd_probe.py`, `planes.py`.

> **Full standalone handover for this feature:** see [`notes/handover-focus-peaking.md`](handover-focus-peaking.md) — self-contained resume doc (goal, pipeline model, every anchor, what's proven/open, the three candidate luma routes, exact next steps).

## 2026-12-05: 64 Mbps patch CONFIRMED live on a D7200 — in **DX** (not just 1.3× crop), and it's ONE shared table

Resolves the long-standing "medium confidence / DX untested on a D7200" caveat from the 2026-11-30 bitrate analysis. The feature-rich production build (hq64 + co64b + xl-titles, records 0,2,4,6,8,10,12 → 64/60 Mbps) is flashed. Analysed real card clips with `ffprobe` (packet sizes → per-second bitrate).

### The DX-vs-1.3× question — answered, it's one table for both
- **Mapper `FUN_90250426` is crop-blind:** args are only `(size, rate, quality)`, `size` ∈ {0=1080, 1=720, 2=424}. DX-1080 and 1.3×-1080 both pass `size=0` → **same record** (25p → record 6 either way). No crop dimension anywhere in the index.
- **Encoder builder `FUN_9008a3c4`** reads the live movie-mode struct at **`0x1038baa0`** (`+0x19` size, `+0x1a` rate, `+0x1b` quality, `+0x1c` audio-flag), copies the selected record's `max_bps → cfg[9]`, `avg_bps → cfg[10]` into the encoder config. So the patched values feed the same encoder path regardless of crop. (Consistent with the earlier exhaustive scan: no 2nd bitrate table, and the clamp search found nothing caps a video bitrate.)
- **⇒ 1.3× crop is NOT required for the 60 Mbps mode. One table drives both DX and 1.3×.**

### Empirical confirmation (real clips, this build)
| clip | mode | level | avg Mbps | per-s peak | note |
|---|---|---|---|---|---|
| DVC_3974/75/76 | 1080/25p (DX, low-complexity) | 4.1 | 24.7–26.5 | ≤33 | looked "stock" — but it was **VBR under-fill**, scene didn't need the bits |
| DVC_3977 | 1080/50p (1.3× crop only) | 4.2 | 47.4 | — | > stock 50p (42/35) ⇒ patch active |
| **DVC_3978** | **1080/25p (DX, busy/noisy)** | 4.1 | **46.8** | **84.1** | **10 of 26 s ≥60 Mbps; hottest frame ~106 Mbps-equiv** |

- **DVC_3978 is the decisive one:** a high-detail **DX** 25p scene climbs to avg 46.8, per-second peaks of **84 Mbps**, 10 seconds above 60. So the 64/60 patch is **fully live in DX**, and the earlier ~24 Mbps 25p clips were simply content-limited (Nikon's VBR spends only what the picture needs), **not** crop-limited. The owner's read — *"it just didn't need 60 Mbps"* — is correct.
- **`max_bps` (64M) is a target/VBV average, not a hard per-second ceiling:** instantaneous seconds hit 84 Mbps and a frame ~106, with the running average pulled back toward the target. This also explains the 50p clip sitting at 47 avg — content-limited, not cap-limited.
- **Level (4.1 vs 4.2) is frame-rate-driven, not bitrate-driven** (50p's macroblocks/s needs 4.2; 25p fits 4.1 even at 60+ Mbps) — so it is *not* a signal of the bitrate target. Don't read the level as a bitrate cap.

### Net
Confidence that the D7200 records ~64 Mbps HQ without side effects: **medium → high** (now field-proven on a D7200 in DX, peaks to 84 Mbps/s, clips play back fine). Anchors: table `0x902ccd8c` (record 6 = 1080/25p HQ, `max/avg` at B-offset `0x2ace44/48`); mapper `0x90250426`; encoder builder `0x9008a3c4`; live movie-mode struct `0x1038baa0` (`+0x19/0x1a/0x1b/0x1c`).
