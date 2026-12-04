# D7200 1.04: `debugbridge-v4` — RAM peek + live-frame commit hook (experimental debug build)

**Status: v4, built 2026-12-04. NOT yet flashed, NOT yet camera-tested.** Builds on the camera-proven v2 RAM peek and the camera-proven v3 `peekc` (cache-invalidated read). v4 keeps `peek`/`peekc` and **drops `peekio`** (v3's raw-MMIO read froze the PTP task — see the v3 README). In its place it adds a **per-frame hook on the live-view display commit** that captures the live image layer's handle, so the host can finally locate and read the live frame buffer. This is **feature (A') leg 1**: read the live luma.

Standalone debug build — nothing a normal shooter sees changes, except the tiny per-commit hook described below.

## What it does

**Two read opcodes** (host sends `address`, `length`; camera returns the bytes; read-only):

| Op | Name | Range | Notes |
|---|---|---|---|
| `0x90D0` | `peek` | RAM `0x10000000..0x27FFFFFF` | Unchanged from v2. |
| `0x90D2` | `peekc` | RAM `0x10000000..0x27FFFFFF` | Invalidates the D-cache first (inline `DCIMVAC`, 32-B lines), so a write-back-cached DMA buffer reads coherently. Camera-proven in v3. |

**One per-frame hook** on `FUN_9011059c` (the display-layer commit), image path only (layer mode ∈ {0,1}):

- `0x901105e8 ldr r6,[r7,#0x2c]` (r6 = the live `layerobj`) is **left in place**; the hook steals the next two instructions at `0x901105ea` (`ldrb.w ip,[r6]` + `b 0x901105f2`), replicates them in the cave, and resumes at the site end `0x901105f0`.
- Each image-layer commit it writes a 20-byte **stash** to `STASH = 0x10115a00` — inside the firmware **debug log ring** (`0x100f5a74`, which is idle: logging is off, confirmed on the live camera):

  | off | field | source |
  |---|---|---|
  | `+0x00` | magic `0xF0CA5EED` | sentinel: host knows the hook ran |
  | `+0x04` | framecount | ++ each commit (proves liveness) |
  | `+0x08` | layerobj | `r6` |
  | `+0x0c` | buf | `*(layerobj+0x30)` — the live frame buffer |
  | `+0x10` | width | `*(layerobj+0x10)` u16 |
  | `+0x14` | height | `*(layerobj+0x14)` u16 |
  | `+0x18` | kind | `*layerobj` |
  | `+0x1c` | fmt | `*(layerobj+1)` |

- After writing, the hook **cleans that cache line to DRAM** (inline `DCCMVAC`, the exact ROM form at `0x900201b0`, `dsb sy`) so the host `peek` reads it fresh (the ring is in the write-back-cached band).
- It preserves `r0-r3` (`r0` is live = the layer index), leaves `r6`/`ip` as the stock code expects, and never touches the log **control** block (`0x100a1bb0`), so `log` still reports the ring empty.

**Host:** `tools/debugbridge.py` — `stash` prints the captured fields; `grab [-o FILE]` reads the stash, checks the magic, then `peekc`s `buf` for `width*height*bpp` (default YUV422, 2 bpp) into a file → feed `tmp/fp-validator/peak.py --luma`.

## Risk

- Everything in the v2/v3 "Risk" sections applies (a faulting read freezes the PTP task until a battery pull; the opcodes are reachable by any PTP peer on the session).
- **The hook writes memory** — but only the 20-byte stash inside the **idle** log ring. It never writes a stock structure or the log control block. If firmware logging is somehow switched on, it and the stash could overwrite each other — keep logging off while using this build.
- The hook dereferences `layerobj` exactly where the stock code already does (`+0x30`/`+0x10`/`+0x14` are read on a valid image commit), so on a real frame it adds no new fault surface. It runs ~25 instructions + a one-line cache clean per image commit.
- `peekio`/MMIO is **gone** from this build, so the v3 freeze path is not reachable here.

## Files

| | |
|---|---|
| `D7200_0104.bin` | Firmware package, official name. SHA256 `0be93de0fc8a511302fe0fdd484da950dff5acd1f8114ecb561508d98530956b` (not in git; rebuild it) |
| `diff-report.md` | Every changed byte, written by `nkfw.py build` (not in git) |
| Base | `D7200_0104.bin` SHA256 `68cc80ff6308ab1b8cd05d3d13efee5637a0abb384996e60d5e17ffe894e8cec` |
| Spec | `tools/patches/D7200_0104_debugbridge_v4.json`. Pinned: `expected_sha256` `0be93de0…956b`. |
| Source | `tools/cave/d7200_0104_debugbridge_v4.S` |
| Host tool | `tools/debugbridge.py` (`stash` / `grab`) |

Rebuild: `nkfw.py build fw/orig/D7200_0104.bin tools/patches/D7200_0104_debugbridge_v4.json <outdir>`; the pinned `expected_sha256` proves a byte-identical result. The spec regenerates from the `.S` via `mkspec.py --base-spec ''`.

## What changed

317 package bytes differ from the base. **Three** changes (two sites + cave):

| Where | Old → New |
|---|---|
| `0x901057f8` (12 B) in the vendor-op executor `FUN_90105740` | `Operation_Not_Supported` fall-through → `b.w peek_entry` + `nop` |
| `0x901105ea` (6 B) in the display-layer commit `FUN_9011059c` | `ldrb.w ip,[r6]; b 0x901105f2` → `b.w hook_entry` + `nop` |
| Cave `0x90275000..0x90275152` (338 B, stock zero padding) | zeros → `peek_entry` (dispatch + peek/peekc) and `hook_entry` (the stash) |

- No PC-relative literal loads, no `blx`, no computed jumps; `mcr`/`dsb`/`isb` are permitted and accepted by the decode gate. Resume target `resume_hook = 0x901105f0` is the end of the commit site.

## Verification

From `nkfw.py build` / `selftest`:

- [x] output decodes and round-trips; package size, header, block table, trailer unchanged
- [x] block 0 (A) and block 1 (WMA) byte-identical — only the B block changes
- [x] every block CRC valid; only the listed bytes and the B-block CRC differ
- [x] encrypted diff offsets == decoded diff offsets
- [x] output SHA256 == spec `expected_sha256` (pinned); `nkfw.py selftest` gate 5 ALL PASS
- [x] `mkspec.py` static checks ALL PASS: assembly, orig bytes of **both** sites, FW witnesses, cave bounds, **no stock branch into either patched range**, full decode incl. the inline cache ops, resume point validated

**Not camera-tested.** `peek`/`peekc` match the proven v2/v3 paths; the commit hook is new.

## How to use

Flash this build, enable Wi-Fi (or USB), put the camera in **live view**, then:

```sh
python3 -I tools/debugbridge.py --wifi 192.168.1.1 --iface <nic> stash          # see the captured handle
python3 -I tools/debugbridge.py --wifi 192.168.1.1 --iface <nic> grab -o tmp/postflash/frame.bin
python3 -I tmp/fp-validator/peak.py --luma tmp/postflash/frame.bin --w <W> --h <H>
```

Run `stash` twice — if `framecount` advances, the hook is live. If `buf` is in the uncached `0x12+` band, even a plain `peek` of it reads live; `grab` uses `peekc` either way. If `buf`/dims look wrong, the live layer may not carry a DRAM raster (HW stream) — that's the result that decides whether (A') does a CPU Sobel or must tap the ISP.

## How to revert

- Flash any feature build or Nikon's original 1.04 package (`fw/orig/D7200_0104.bin`). This build shares no patch sites with the movie builds, so swapping is clean.
- The patch writes only the 20-byte stash in the idle log ring; it cannot have altered any recorded file or stock state.
