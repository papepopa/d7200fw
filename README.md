# d7200fw: Nikon D7200 firmware patches (C 1.04)

Tools, patch sources and notes for modifying the **Nikon D7200** camera firmware **C 1.04**. Most of the work is about movie recording:

- **HQ 64 Mbps:** High-quality movie bitrate raised to 64/60 Mbps (max/avg), a port of the Nikon-Patch D5300/D3300 patch.
- **co64:** clips larger than 4 GiB on exFAT cards get 64-bit chunk offsets in the MOV file.
  - Without it, the 64 Mbps patch overwrites the start of the clip once it passes 4 GiB.
  - FAT32 cards keep the stock 4 GiB stop (FAT32 guard).
- **Longer clips:** a bigger per-clip index and clip-length table (`xl`: up to 9:00:00 per clip, card space permitting).
- **Movie time field:** the live-view time field shows hours (`01h23m`) and switches to **elapsed time while recording** ("auto" mode).
- **Menu titles:** menu titles get a ` :3` suffix (English + German). Mostly a harmless proof of concept for UI patches.

> **This repository contains no Nikon firmware.** You need Nikon's own updater for your camera, and the tools build a patched package from it on your machine.

---

## ⚠️ Read this first: risks and precautions

**Flashing modified firmware can permanently brick your camera, void your warranty, corrupt recordings, or damage hardware.** Nothing here is endorsed by Nikon, and there is **no warranty** (see `LICENSE`, sections 15–16). You use it entirely at your own risk.

- **One camera, one firmware.** Every patch is for **D7200, firmware C 1.04** only.
  - `nkfw.py build` refuses any base package whose SHA256 isn't the expected Nikon original, so don't try to bypass that.
  - Other models (D7100, D7500, D5300 …) and other versions have different code at different addresses.
- **Tested on one camera only.** The builds were tested on a single D7200 (C 1.04, L 2.009) by its owner. That's far from broad coverage.
- **Check what you flash.** Before flashing anything:
  - compare its SHA256 with the build's README
  - read that README's **confidence**, **test plan** and **how to revert** sections
- **Some builds are known bad.** The specs for the builds marked "don't flash again" or "don't use" in the table below are kept for history.
- **Normal firmware-update precautions apply:**
  - Use a fully charged battery.
  - Never turn the camera off, open the card door or remove the battery during an update.
  - Use a card freshly formatted in the camera.
  - Follow Nikon's official instructions for the update procedure.
- **Plan your way back first.** The camera accepted repeated packages with version 1.04 during this work, which is how builds were swapped and reverted. Nikon's original 1.04 package is the way back to stock (that exact step wasn't tested here).
- **Not covered:** in-camera playback of clips > 4 GiB, HDMI output, and other camera functions. They aren't tested, or only lightly.
- **AI was used to generate code (see [AI disclosure](#ai-disclosure)).** Review it before trusting it with your camera.

---

## Builds

Each build's `README.md` is under `fw/out/<build>/`: what it changes, the checks it passed, confidence, the test plan and how to revert. The firmware package itself is **not** in git; rebuild it from its spec (see [Building a package](#building-a-package)). A rebuild is byte-identical, and the spec's `expected_sha256` proves it.

The "NOT camera-tested" notes inside the specs and the `.S` source headers were written at build time. They stay as they are because each pinned spec records its source's SHA256. The current status is the table below and each build's README.

| Build | Spec (`tools/patches/`) | Contents | Status on the test camera |
|---|---|---|---|
| `d7200-0104-xl-titles-hourauto` | `D7200_0104_hq64_co64b_xl_titles_hourauto.json` | HQ64 + co64 v2b + FAT32 guard + xl clips (≤ 9 h) + titles + time field auto mode (`01h23m`; elapsed while recording) | **On the camera, works.** The field switches with about 1 s lag at start/stop. |
| `d7200-0104-xl-titles-hour` | `D7200_0104_hq64_co64b_xl_titles_hour.json` | Same, but the time field shows remaining time only (`8h40m`) | Flashed, works |
| `d7200-0104-xl-titles` | `D7200_0104_hq64_co64b_xl_titles.json` | HQ64 + co64 v2b + FAT32 guard + xl clips + titles | Flashed (shown `520m05s` remaining, confirming the xl table) |
| `d7200-0104-long-titles` | `D7200_0104_hq64_co64b_long_titles.json` | HQ64 + co64 v2b + FAT32 guard + 1.89× clips + titles | Flashed, tests 1–3 passed |
| `d7200-0104-co64b-titles-normal` | `D7200_0104_hq64_co64b_normal_titles.json` | co64 v2b with stock clip limits | Flashed (its v2b fix is camera-proven through `long-titles`) |
| `d7200-0104-hq64mbps` | `D7200_0104_hq64.json` | HQ 64 Mbps only | Flashed, works (stock 4 GiB issue at 64 Mbps: clips wrap past 4 GiB) |
| `d7200-0104-hq64-titles` | `D7200_0104_hq64_titles.json` | HQ64 + titles | Flashed, superseded |
| `d7200-0104-co64-titles`, `-co64-titles-normal` | `D7200_0104_hq64_co64*.json` | co64 **v2a** | Flashed; **don't flash again.** It has the co64 write bug (corrupts clips > 4 GiB; camera-confirmed). |
| `d7200-0104-hq64-cap8` | `D7200_0104_hq64_cap8.json` | 8-minute cap experiment | Flashed; **don't use** (obsolete, wrong premise; the 8:00 stop wasn't checked) |
| `d7200-0104-debugbridge` | `D7200_0104_debugbridge.json` | **Standalone debug build** (no movie patches): the **debug bridge** — read-only RAM peek as vendor PTP op `0x90D0`, over USB or Wi-Fi/PTP-IP | **On the camera, works (v2).** Many peeks per session with no wedge; guarded out-of-range reads return `Invalid_Parameter`. Experimental — see [Debug bridge](#debug-bridge-read-only-ram-peek-experimental) and its exposure warning. |
| `d7200-0104-debugbridge-v3` | `D7200_0104_debugbridge_v3.json` | **Superset of v2** (standalone): adds `0x90D1` **peekio** (read HW registers, e.g. the compositor at `0x08004000`) and `0x90D2` **peekc** (RAM read with a D-cache invalidate, for cached DMA buffers). `0x90D0` peek is byte-for-byte v2. | **Flashed + camera-tested: `peekc` works; `peekio` FROZE the PTP task** (raw-MMIO read; recovered by battery pull). Use v4 instead. See its build README. |
| `d7200-0104-debugbridge-v4` | `D7200_0104_debugbridge_v4.json` | **v2 peek + v3 peekc + a per-frame LV-commit hook** (standalone) that stashes the live image-layer handle (`layerobj`, buffer, dims) into the idle log ring so the host can read the live frame. `peekio` dropped. Host `stash`/`grab` commands. | **Built, selftest ALL PASS; NOT yet flashed / camera-tested.** This is feature (A') leg 1. See its build README. |

`D5300_0103.json` and `D3300_0102.json` are not D7200 builds. They reproduce the Nikon-Patch web tool's output byte for byte and serve as the pipeline's reference check (selftest gate 5).

---

## Debug bridge: read-only RAM peek (experimental)

Separate from the movie work, there's a **read-only RAM-peek** debug capability:

- **`tools/cave/d7200_0104_debugbridge.S`** — a standalone patch adding one vendor PTP operation, opcode `0x90D0`. The host sends an `(address, length)` pair; the camera copies `[address, address+length)` from real RAM (`0x10000000..0x27FFFFFF`, the whole 384 MiB main DRAM) back over the PTP data phase. It **never writes** camera memory, hooks only the executor's unknown-opcode fall-through (so stock operations are untouched), and refuses out-of-range or zero-length reads.
- **`tools/debugbridge.py`** — the host tool (stdlib-only for Wi-Fi; USB needs `pyusb`). `libgphoto2` can't speak `0x90D0`, so it talks raw PTP over USB bulk endpoints **or** PTP-IP over Wi-Fi. It offers `info`, `peek ADDR LEN`, `log`, and a persistent-session `repl` that issues many peeks over one long-lived session. Built against the D7200, proven over Wi-Fi.
- The build is **`fw/out/d7200-0104-debugbridge/`** (see its README), from the pinned spec `tools/patches/D7200_0104_debugbridge.json` (`selftest` gate 5 rebuilds it to the expected SHA256). It's a debug/experimental build — read the exposure warning below before flashing it.
- **`d7200-0104-debugbridge-v3`** (`tools/cave/d7200_0104_debugbridge_v3.S`, build `fw/out/d7200-0104-debugbridge-v3/`) is a strict **superset**: it keeps `0x90D0` peek byte-for-byte and adds `0x90D1` **peekio** (read a HW-register window — the display/compositor block at `0x08000000..0x08010000`, incl. `0x08004000`) and `0x90D2` **peekc** (a `peek` that invalidates the D-cache first, so write-back-cached DMA buffers read coherently). The host tool grows matching `peekio`/`peekc` subcommands. Built + `selftest` ALL PASS; flashed + camera-tested — **`peekc` works on silicon, but `peekio` froze the PTP task** (raw-MMIO read; battery-pull recovery). See the v3 build README.
- **`d7200-0104-debugbridge-v4`** (`tools/cave/d7200_0104_debugbridge_v4.S`, build `fw/out/d7200-0104-debugbridge-v4/`) is the current debug build: v2 `peek` + v3 `peekc`, `peekio` **removed**, plus a **per-frame hook on the live-view display commit** (`FUN_9011059c`) that stashes the live image-layer handle — `layerobj`, frame buffer, width/height, kind/format — into the idle debug log ring, cleaning the cache line so the host reads it fresh. The host tool gains `stash` (print it) and `grab` (dump the live frame via `peekc`). This is **feature (A') leg 1**: locate and read the live luma. Built + `selftest` ALL PASS, **not yet flashed/camera-tested**; the hook writes only a 20-byte stash in the idle log ring — see the v4 build README.

> **Exposure warning.** A camera flashed with this build exposes its RAM to *any* PTP peer on the active session. With built-in Wi-Fi enabled and paired, that includes Wi-Fi clients, not just a USB tether. A read that faults freezes the PTP task until a battery pull (it's a hang, not damage — nothing is written). It's a debug tool; don't leave it on a camera you then expose to a network.

---

## Repository layout

| Path | What |
|---|---|
| `tools/nkfw.py` | Package tool: decode, CRC, patch, rebuild, self-test |
| `tools/cave/mkspec.py` | Assembles a patch source (`.S`), checks it against the firmware and writes a patch spec |
| `tools/cave/*.S` | Patch sources: `co64` (co64 + clip limits + FAT32 guard), `titles`, `hourfield`, `hourauto`, `debugbridge` (debug RAM peek); `archive/` holds older versions |
| `tools/patches/*.json` | Patch specs: every changed byte with its original bytes, pinned to the output SHA256 |
| `tools/debugbridge.py` | Host tool for the `debugbridge` debug build: read-only RAM peek over USB or Wi-Fi (see above) |
| `tests/` | Emulator tests (unicorn) that run the real patched code from a built package |
| `ghidra/scripts/nkghidra.py`, `ghidra/*.json` | Ghidra (pyghidra) driver and the query/map files used for the analysis |
| `scratch/` | One-off analysis scripts (see `scratch/README.md`) |
| `notes/findings.md` | The full reverse-engineering log: addresses, reasoning, camera results, decisions |
| `fw/out/<build>/README.md` | Per-build documentation |

Not in git (see `.gitignore`):
- `fw/orig/` (Nikon originals)
- `fw/dec/` (decoded blocks)
- built `.bin` packages
- the Ghidra project
- `tmp/` (work dirs and scratch output)
- the upstream `nikon-firmware-tools` clone

---

## Requirements

Tested on Arch Linux (btw). Versions are the ones used; nearby versions likely work.

| Tool | Used for | Version used |
|---|---|---|
| Python 3 (stdlib only) | `nkfw.py`, `mkspec.py` | 3.14 |
| `llvm-mc` (LLVM) | Assembling patch sources (`mkspec.py`) | 23.1 |
| `7z` (p7zip) | Extracting Nikon's updater `.exe` | any |
| `libunicorn.so.2` (unicorn C library) | `tests/` via `tests/ucshim.py` (ctypes; the Python bindings aren't needed) | 2.1.4 |
| `capstone` (Python), `numpy` | Some `scratch/` scripts | 5.0.9 |
| Ghidra + `pyghidra` | Analysis only (`ghidra/scripts`, `scratch/deep.py`) | 12.2 |

Run Python as `python3 -I …` (isolated mode). All commands below run from the repo root.

---

## Getting the original firmware

1. Download the D7200 **C 1.04** updater from Nikon's download center. The Windows file is `F-D7200-V104W.exe`, SHA256 `958c3ff2090a2668c767974146e2dfb6c3e0cc43d3d41c94cca1b129045c597a`.
2. Extract it without running it:
   ```sh
   mkdir -p fw/orig && cp F-D7200-V104W.exe fw/orig/
   7z e -ofw/orig fw/orig/F-D7200-V104W.exe D7200Update/D7200_0104.bin
   sha256sum fw/orig/D7200_0104.bin   # must be 68cc80ff6308ab1b8cd05d3d13efee5637a0abb384996e60d5e17ffe894e8cec
   ```
3. Treat `fw/orig/` as read-only: the tools only read it.
4. For `mkspec.py`'s cross-check, also decode the package once:
   ```sh
   python3 -I tools/nkfw.py decode fw/orig/D7200_0104.bin fw/dec/D7200_0104
   ```
5. **Optional, for the full self-test:** add these to `fw/orig/`. Their hashes are in `notes/findings.md`.
   - D5300 1.03 (`D5300_0103.bin`) and D3300 1.02 (`D3300_0102.bin`), extracted the same way
   - the Nikon-Patch web tool's outputs for them, in `fw/orig/ref-webtool/patched_<name>.bin`

---

## Tool guide

### `tools/nkfw.py`: package tool

```sh
python3 -I tools/nkfw.py info   PKG                  # header, blocks, CRC status, round trip
python3 -I tools/nkfw.py decode PKG OUTDIR           # each decoded block + manifest.json
python3 -I tools/nkfw.py build  BASE SPEC.json OUTDIR  # patch, fix CRC, re-encode, verify, diff-report.md
python3 -I tools/nkfw.py selftest                    # gates 3/4 on fw/orig/*.bin, gate 5 = rebuild every pinned spec
```

- **Format:** a Nikon package is XOR-obfuscated with a fixed, position-keyed stream. Each block ends in a CRC-16/XMODEM.
- **What `build` refuses:**
  - a base whose SHA256 doesn't match the spec
  - original bytes that don't match
  - touching any block other than the `B` firmware block
  - writing over CRC bytes
- **What `build` checks after writing:**
  - The output decodes again.
  - Only the listed bytes and that block's CRC differ.
  - The output matches the spec's `expected_sha256` when the spec has one.
- **`selftest` needs** the base package of every pinned spec in `fw/orig/`. With only `D7200_0104.bin` present, the D5300/D3300 specs fail with "file not found".
- **XOR table cross-check:** it reads `tools/nikon-firmware-tools/Nikon-Patch-JS/src/nikon_patch/xor.c` if you clone upstream there; otherwise it's skipped.

### Building a package

```sh
python3 -I tools/nkfw.py build fw/orig/D7200_0104.bin \
    tools/patches/D7200_0104_hq64_co64b_xl_titles_hourauto.json fw/out/d7200-0104-xl-titles-hourauto
sha256sum fw/out/d7200-0104-xl-titles-hourauto/D7200_0104.bin   # compare with the build README
```

### `tools/cave/mkspec.py`: from assembly source to patch spec

```sh
python3 -I tools/cave/mkspec.py --src tools/cave/d7200_0104_hourauto.S \
    --base-spec tools/patches/D7200_0104_hq64_co64b_xl_titles.json \
    --work tmp/hourauto-build --out tools/patches/NEW_SPEC.json     # or --check-only
```

- **Source layout:**
  - The source is one `.text` section that **is** the B block (`0x90020000`). There's no linker; llvm-mc resolves the branches.
  - `SITE name, va, len, fn_start, fn_end` marks a code patch site, with its original bytes in the `@ orig <hex>` comment; `DSITE` marks data.
  - New code goes in a **cave**: stock zero padding.
- **Checks it runs** (it writes no spec if any fails):
  - Every site's original bytes match the firmware.
  - No stock branch lands inside a patched range.
  - Caves were all zero.
  - All code decodes fully.
  - Every branch goes to the cave, a known firmware function, or `resume_<site>`.
  - There are **no PC-relative literal loads, no `blx`** (ARM/Thumb interworking) and no computed jumps. Use `movw`/`movt` for constants.
- **Spec chaining:** `--base-spec` keeps an existing spec's patches in front.
- **Pinned specs:** a spec with `expected_sha256` is never overwritten. Write a new spec instead.
- **Cave map (B block):**

  | Range | Used by |
  |---|---|
  | `0x90275000..0x902753ea` | `co64` |
  | `0x90277000..0x902772c0` | `titles` |
  | `0x90277800..0x902778bc` | `hourfield` or `hourauto` (one or the other) |
  | from `0x90278000` | The MMU L1 page table. Don't touch. |

- **Caves are read-only at run time:** the MMU maps B code sections privileged read-only. Patches that need state must use existing RAM.

### `tests/`: emulator tests

They run the real code of a built package in unicorn, Thumb-2, with stubbed firmware services.

```sh
python3 -I tests/emutest.py      fw/out/<build>/D7200_0104.bin   # co64 / titles routines (47 checks)
python3 -I tests/layouttest.py   fw/out/<build>/D7200_0104.bin   # writer index layout (FUN_900fe97a)
python3 -I tests/hourfmt_emu.py  pkg fw/out/d7200-0104-xl-titles-hour/D7200_0104.bin     # every u16 value
python3 -I tests/hourauto_emu.py fw/out/d7200-0104-xl-titles-hourauto/D7200_0104.bin     # 292 157 cases
```

`emutest.py` reads symbol tables from `tmp/cave-build/co64.o` and `tmp/titles-build/co64.o`, so run `mkspec.py` on `d7200_0104_co64.S` and `d7200_0104_titles.S` first, with those `--work` dirs.

### Writing a new patch: the process used here

1. **Find the code:** Ghidra plus the `scratch/` scans. Record everything in `notes/findings.md`.
2. **Write the source:** a new `.S` with the smallest change that works, in a free cave range.
3. **Check and build:** `mkspec.py` (all PASS), then `nkfw.py build` (all gates PASS).
4. **Test:** an emulator test over the full input range, plus a control run on a build without the patch, which must FAIL.
5. **Pin:** add `expected_sha256` to the spec; `nkfw.py selftest` must be ALL PASS.
6. **Document:** a README in `fw/out/<build>/` with confidence, a camera test plan and the revert path.
7. **Camera test:** a human does it, deliberately, after reading the README.

---

## Credits

- **[nikon-firmware-tools](https://github.com/simeonpilgrim/nikon-firmware-tools)** by Simeon Pilgrim and the NikonHacker team. `nkfw.py`'s package XOR/CRC logic is ported from its `Nikon-Patch-JS` code, and the HQ 64 Mbps patch is a port of the Nikon-Patch D5300/D3300 patch.
- **[NikonHacker](https://nikonhacker.com)** for years of public research on Nikon firmware.
- Not affiliated with or endorsed by Nikon Corporation. "Nikon" and "D7200" are trademarks of Nikon Corporation; they're used here only to name the hardware this work targets.

## AI disclosure

AI has been used to generate code and documentation in this repository: **Claude Opus 5.5** (Anthropic), working in Claude Code under a human owner's direction.

- **The human owner:** set the goals, made every design decision, reviewed the results, and did all flashing and camera testing.
- **The AI:** never flashed anything and had read-only access to the camera's card.
- The documented checks (gates, emulator tests, pinned hashes) exist because generated code needs independent verification. They don't replace your own review.

## License

GPL-3.0-only for the code and documentation in this repository; see `LICENSE`. It covers no Nikon code or data. You obtain the firmware yourself, under Nikon's terms.
