# D7200 1.04: `debugbridge` — read-only RAM peek as vendor PTP op `0x90D0` (experimental debug build)

**Status: v2, built + fixed 2026-12-03. Flashed by the owner and proven on the camera over Wi-Fi** (PTP-IP): **many** peeks in one session run back-to-back with no stall and no wedge, out-of-range reads return `Invalid_Parameter` and the session keeps going, and `peek 0x10000000` returns live ARM reset-vector code. This replaces the broken **v1** (see "Bug history" below), which delivered exactly one read and then wedged the camera. (The `diff-report.md` and the `.S` header still read "NOT FLASHED, NOT CAMERA-TESTED" — build-time text, kept as written; this README is the current status.)

This is a **standalone debug build**, not stacked on the movie-recording patches. It adds exactly one thing: a vendor PTP operation that reads camera RAM back to the host. It changes nothing a normal shooter sees.

## What it does

Adds vendor operation **opcode `0x90D0`**. The host sends it with two `uint32` parameters — `address`, `length` — and the camera copies `[address, address+length)` into the PTP data phase and replies `Response_OK` (`0x2001`).

- **Read-only.** It never writes camera memory. The handler only issues the stock copy/send helpers.
- **Guarded range:** `address` must lie in real RAM `0x10000000..0x27FFFFFF` (`RealMemEnd`). Out-of-range or zero length is refused with `Invalid_Parameter` (`0x201D`) and no data phase.
- **Clamped:** `length` is clamped to the region end and to the `0x7FFF4`-byte shared PTP buffer.
- **Surgical hook:** it intercepts only the executor's `Operation_Not_Supported` fall-through (`FUN_90105740` @ `0x901057f8`, reached when an opcode is unknown). Every stock opcode is unaffected, and every *other* unknown opcode still gets the stock `0x2005`. `libgphoto2` never emits `0x90D0`.

The host side is **`tools/debugbridge.py`** (works over USB bulk endpoints or Wi-Fi / PTP-IP). See the repo README's "Debug bridge" section.

## Bug history: v1 wedged after one read; v2 fixes it

**v1** (`.S` returning `1`, pinned `3ac463cb…`) delivered its data and response correctly, but then **wedged the camera** — the PTP task froze, the camera would not power off, and only a battery pull recovered it. Root cause, traced 2026-12-03 from a PTP-IP packet trace plus the executor disassembly:

- The command loop at `0x900a896a` does: `if (FUN_90105740(container) != 0) FUN_90105804(container);`
- `FUN_90105804` is the per-op completion: it re-looks-up the opcode via `FUN_9010564c` and calls `descriptor->[0x14]()`.
- `0x90D0` is **not a registered opcode**, so `FUN_9010564c(0x90D0)` returns **NULL**, and `FUN_90105804` dereferences `NULL+0x14` — a **data abort that faults the PTP task.**
- v1's handler returned `1` (copied from the real GET handler `FUN_9021b002`, which *is* registered, so its cleanup works). Returning `1` triggered the crashing cleanup on our unregistered opcode. The data phase + response went out *before* the fault, so a single peek appeared to "work" and then the camera hung.

**v2 fix:** every return path returns **`0`**, exactly like the stock `Operation_Not_Supported` path. The loop then **skips** `FUN_90105804` (as it does for every unknown opcode, which reply `0x2005` over and over without wedging). The data phase and response are still sent by our handler; we only skip a completion routine that does not exist for an unregistered opcode. Two bytes in the cave changed (`movs r0,#1` → `movs r0,#0` at `peek_respond` and `peek_badparam`); the site jump is unchanged.

**Residual unknown (camera-only):** a registered GET op's `[0x14]` might also release a transfer lock. The multi-op session test above shows it does not matter in practice — consecutive peeks and the shared buffer keep working.

## Risk

- A read that **faults** (bad address inside the guarded range, e.g. an unmapped hole) freezes the PTP task until a battery pull. Nothing is flashed or corrupted by that; it is a hang, not damage. The range guard (`0x10000000..0x27FFFFFF`) prevents this for all in-range reads; there are no known holes in that range.
- The opcode is reachable by **any PTP peer on the active session**. If built-in Wi-Fi is enabled and paired, a Wi-Fi client can also issue it — the body cannot distinguish USB tether from PTP-IP at this layer. Treat a camera running this build as exposing its RAM to anything on its session.

## Files

| | |
|---|---|
| `D7200_0104.bin` | Firmware package, official name. SHA256 `2e7ad5859b18ce648c9aca2f167299d23e8fc05ec5aec87be5ab890a1c9702b4` (not in git; rebuild it) |
| `diff-report.md` | Every changed byte, written by `nkfw.py build` (not in git) |
| Base | `D7200_0104.bin` SHA256 `68cc80ff6308ab1b8cd05d3d13efee5637a0abb384996e60d5e17ffe894e8cec` |
| Spec | `tools/patches/D7200_0104_debugbridge.json`. Pinned: `expected_sha256` `2e7ad585…02b4`. |
| Source | `tools/cave/d7200_0104_debugbridge.S` (sha256 `418c807008d985eee990f432f585b6bca7d7e85f4d1cb0e3fb6031e0fa8ff94f`) |
| Host tool | `tools/debugbridge.py` |

Rebuild it with `nkfw.py build fw/orig/D7200_0104.bin tools/patches/D7200_0104_debugbridge.json <outdir>`; the pinned `expected_sha256` proves a byte-identical result. The spec regenerates from the `.S` via `mkspec.py` (standalone, `--base-spec ''`).

## What changed

158 package bytes differ from the base.

| Where | Old → New |
|---|---|
| `0x901057f8` (12 B) in the vendor-op executor `FUN_90105740` | the `Operation_Not_Supported` fall-through → `b.w peek_entry` + `nop` padding |
| Cave `0x90275000..0x902750aa` (170 B, stock zero padding before the L1 page table) | zeros → `peek_entry` |

- **Cave map:** `0x90275000..0x902750aa`. Free of the movie patches' caves (`co64` `…5000..53ea`, `titles` `…7000..72c0`, `hourfield`/`hourauto` `…7800..78bc`), and well below the L1 page table at `0x90278000`.
- The hook validates the opcode, address and length; calls the stock memcpy into the shared buffer and the stock data-send helper; replies `OK`, `Invalid_Parameter`, or `Incomplete_Transfer` (send failed); and **returns 0** so the command loop skips the per-op completion (see "Bug history"). No PC-relative literal loads, no `blx`, no computed jumps (`mkspec.py`'s rules).

## Verification

From `nkfw.py build` / `selftest`:

- [x] output decodes and round-trips; package size, header, block table and trailer unchanged
- [x] block 0 (A) and block 1 (WMA co-processor) byte-identical — only the B block changes
- [x] every block CRC valid in the output
- [x] only the listed bytes and the B-block CRC differ (`c8cc` → `3c80`)
- [x] encrypted diff offsets == decoded diff offsets
- [x] output SHA256 == spec `expected_sha256` (pinned); `nkfw.py selftest` gate 5 ALL PASS
- [x] `mkspec.py` static checks ALL PASS (assembly, orig bytes, FW witnesses, cave bounds, no stock branch into the patch, full decode)

**Camera-proven over Wi-Fi (v2):** multiple peeks in one PTP-IP session with no stall/wedge; a guarded out-of-range read returned `Invalid_Parameter` and the session continued; a clean `quit`. **No emulator test** exists for this patch (the `tests/` harness covers the co64/titles/hour routines, not the PTP executor hook).

## How to use

Flash this build, enable the camera's Wi-Fi (or connect USB), then:

```sh
python3 -I tools/debugbridge.py --wifi 192.168.1.1 --iface <nic> info
python3 -I tools/debugbridge.py --wifi 192.168.1.1 --iface <nic> peek 0x10000000 256
python3 -I tools/debugbridge.py --wifi 192.168.1.1 --iface <nic> repl   # persistent session, many ops
```

## How to revert

- Flash any feature build (e.g. `d7200-0104-xl-titles-hourauto`, SHA256 `083f7e45…56a7`) or Nikon's original 1.04 package. This build shares no patch sites with the movie builds, so swapping is clean.
- The patch only reads memory; it cannot have altered any recorded file.
