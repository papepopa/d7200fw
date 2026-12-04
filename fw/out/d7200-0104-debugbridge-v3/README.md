# D7200 1.04: `debugbridge-v3` — read-only RAM + HW-register debug bridge (experimental debug build)

**Status: v3, built 2026-12-04. NOT yet flashed, NOT yet camera-tested.** This is a strict superset of the proven **v2** (`fw/out/d7200-0104-debugbridge/`, flashed + camera-proven over Wi-Fi). v3 keeps v2's `0x90D0` RAM peek **byte-for-byte** and adds two opt-in read opcodes. Because they are new opcodes, flashing v3 changes nothing a stock camera or an existing v2 host workflow sees — `peek` behaves exactly as on v2.

This is a **standalone debug build**, not stacked on the movie-recording patches. It changes nothing a normal shooter sees.

## What it does

Three vendor read operations, each taking two `uint32` params (`address`, `length`) and returning `[address, address+length)` in the PTP data phase with `Response_OK` (`0x2001`). **All read-only** — they only ever call the stock copy/send helpers; they never write camera memory.

| Op | Name | Range | Notes |
|---|---|---|---|
| `0x90D0` | `peek` | RAM `0x10000000..0x27FFFFFF` | Unchanged from v2. Cached-band (`0x10000000..0x11FFFFFF`) reads may be **stale** to the host. |
| `0x90D1` | `peekio` | HW registers `0x08000000..0x08010000` | The display/compositor block (incl. `0x08004000`). Word-granular `ldr`/`str` loop; `length` capped to `0x1000` per call and rounded down to a word. **Reads the hardware** — e.g. the compositor DMA-base register (`reg << 6` = the live frame buffer address). |
| `0x90D2` | `peekc` | RAM `0x10000000..0x27FFFFFF` | Same as `peek` but **invalidates the D-cache** over `[addr & ~0x1f, addr+len)` first (inline `DCIMVAC`, 32-byte lines, `dsb`/`isb`), so a write-back-cached DMA buffer reads coherently in-camera. |

- **Guarded ranges.** Out-of-range or zero length is refused with `Invalid_Parameter` (`0x201D`) and no data phase. `length` is clamped to the region end and to the `0x7FFF4`-byte shared PTP buffer (`peek`/`peekc`) or to `0x1000` (`peekio`).
- **Surgical hook.** Like v2, it intercepts only the executor's `Operation_Not_Supported` fall-through (`FUN_90105740` @ `0x901057f8`). Every stock opcode is unaffected; every *other* unknown opcode still gets the stock `0x2005`. `libgphoto2` never emits `0x90Dx`.
- **Return value.** Every path returns `0` (the v2 fix), so the command loop skips `FUN_90105804`'s NULL-deref on these unregistered opcodes. See the v2 README's "Bug history".

The host side is **`tools/debugbridge.py`** (`peek` / `peekc` / `peekio` subcommands + `repl`), over USB bulk endpoints or Wi-Fi / PTP-IP.

## Risk

- **Everything in the v2 README's "Risk" applies** (a faulting read freezes the PTP task until a battery pull — a hang, not damage; the opcodes are reachable by any PTP peer on the active session).
- **`peekio` reads device registers.** Device reads can have **side effects** (clear-on-read status, FIFO pops) and an unmapped register read can fault the PTP task. The allowed window is deliberately narrow (`0x08000000..0x08010000`, 64 KiB) and `length` is capped to `0x1000`. Widening is a one-line constant change in the `.S` (`IO_LO`/`IO_HI`/`IO_CAP`).
- **`peekc` uses an inline `mcr` cache op.** The sequence is standard ARMv7-A `DCIMVAC` (invalidate-only — never clean, so it cannot write a stale CPU line back over fresh DMA data) bracketed by `dsb sy`/`isb sy`, and `mkspec.py`'s decode gate accepts it — but **it has not run in a cave on real silicon.** Exercise it deliberately; it is never triggered by `peek`.

## Files

| | |
|---|---|
| `D7200_0104.bin` | Firmware package, official name. SHA256 `f01c9cd526c66907522f45293197922eb5cdac19da615053c3629c785683be3c` (not in git; rebuild it) |
| `diff-report.md` | Every changed byte, written by `nkfw.py build` (not in git) |
| Base | `D7200_0104.bin` SHA256 `68cc80ff6308ab1b8cd05d3d13efee5637a0abb384996e60d5e17ffe894e8cec` |
| Spec | `tools/patches/D7200_0104_debugbridge_v3.json`. Pinned: `expected_sha256` `f01c9cd5…be3c`. |
| Source | `tools/cave/d7200_0104_debugbridge_v3.S` (sha256 `d765dfcb130de7531b1efc45ea907703a4079baf115ca5a9defe0e21a3d4fdd6`) |
| Host tool | `tools/debugbridge.py` |

Rebuild it with `nkfw.py build fw/orig/D7200_0104.bin tools/patches/D7200_0104_debugbridge_v3.json <outdir>`; the pinned `expected_sha256` proves a byte-identical result. The spec regenerates from the `.S` via `mkspec.py` (standalone, `--base-spec ''`).

## What changed

320 package bytes differ from the base.

| Where | Old → New |
|---|---|
| `0x901057f8` (12 B) in the vendor-op executor `FUN_90105740` | the `Operation_Not_Supported` fall-through → `b.w peek_entry` + `nop` padding |
| Cave `0x90275000..0x90275162` (354 B, stock zero padding before the L1 page table) | zeros → `peek_entry` (3-opcode dispatch + the three read handlers) |

- **Cave map:** `0x90275000..0x90275162` (354 B of the 12 KiB padding). Free of the movie patches' caves (`co64` `…5000..53ea`, `titles` `…7000..72c0`, `hourfield`/`hourauto` `…7800..78bc`), well below the L1 page table at `0x90278000`. (This is a standalone build, so those caves are not present anyway.)
- No PC-relative literal loads, no `blx`, no computed jumps; `mcr`/`dsb`/`isb` are permitted and accepted by the decode gate.

## Verification

From `nkfw.py build` / `selftest`:

- [x] output decodes and round-trips; package size, header, block table and trailer unchanged
- [x] block 0 (A) and block 1 (WMA co-processor) byte-identical — only the B block changes
- [x] every block CRC valid in the output
- [x] only the listed bytes and the B-block CRC differ (`c8cc` → `198c`)
- [x] encrypted diff offsets == decoded diff offsets
- [x] output SHA256 == spec `expected_sha256` (pinned); `nkfw.py selftest` gate 5 ALL PASS
- [x] `mkspec.py` static checks ALL PASS (assembly, orig bytes, FW witnesses, cave bounds, no stock branch into the patch, full decode incl. the inline cache op)

**Not camera-tested.** The `0x90D0` path is identical to the camera-proven v2; `0x90D1`/`0x90D2` are new and unexercised on hardware. No emulator test exists for the PTP executor hook.

## How to use

Flash this build, enable the camera's Wi-Fi (or connect USB), then:

```sh
python3 -I tools/debugbridge.py --wifi 192.168.1.1 --iface <nic> info
python3 -I tools/debugbridge.py --wifi 192.168.1.1 --iface <nic> peekio 0x08004000 0x400   # a HW register window
python3 -I tools/debugbridge.py --wifi 192.168.1.1 --iface <nic> peekc 0x10abcd00 0x50000 -o frame.bin
python3 -I tools/debugbridge.py --wifi 192.168.1.1 --iface <nic> repl   # persistent session, many ops
```

Suggested first use (find the live LV frame): with **v2** you can already peek `0x100f07bc`, follow `+0x454` then `+0x14` to a buffer pointer, and `peek` it — if it lands in the uncached `0x12+` band it reads live. If it reads stale, that is what v3 is for: `peekio` the compositor DMA-base register for the exact address, then `peekc` it coherently. See `notes/findings.md`, "2026-12-04 (cont.)".

## How to revert

- Flash any feature build (e.g. `d7200-0104-xl-titles-hourauto`) or Nikon's original 1.04 package (`fw/orig/D7200_0104.bin`). This build shares no patch sites with the movie builds, so swapping is clean.
- The patch only reads memory; it cannot have altered any recorded file.
