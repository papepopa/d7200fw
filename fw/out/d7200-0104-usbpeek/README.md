# D7200 1.04: `usbpeek` — read-only RAM peek as vendor PTP op `0x90D0` (experimental debug build)

**Status: built 2026-12-03. Flashed by the owner and proven on the camera over Wi-Fi** (PTP-IP): a peek of `0x10000000` returned live ARM reset-vector code, confirming the wireless co-processor forwards op `0x90D0` to the body. (The `diff-report.md` and the `.S` source header still read "NOT FLASHED, NOT CAMERA-TESTED" — that is build-time text, kept as written; this README is the current status.)

This is a **standalone debug build**, not stacked on the movie-recording patches. It adds exactly one thing: a vendor PTP operation that reads camera RAM back to the host. It changes nothing a normal shooter sees.

## What it does

Adds vendor operation **opcode `0x90D0`**. The host sends it with two `uint32` parameters — `address`, `length` — and the camera copies `[address, address+length)` into the PTP data phase and replies `Response_OK` (`0x2001`).

- **Read-only.** It never writes camera memory. The handler only issues the stock copy/send helpers.
- **Guarded range:** `address` must lie in real RAM `0x10000000..0x27FFFFFF` (`RealMemEnd`). Out-of-range or zero length is refused with `Invalid_Parameter` (`0x201D`) and no data phase.
- **Clamped:** `length` is clamped to the region end and to the `0x7FFF4`-byte shared PTP buffer.
- **Surgical hook:** it intercepts only the executor's `Operation_Not_Supported` fall-through (`FUN_90105740` @ `0x901057f8`, reached when an opcode is unknown). Every stock opcode is unaffected, and every *other* unknown opcode still gets the stock `0x2005`. `libgphoto2` never emits `0x90D0`.

The host side is **`tools/usbpeek.py`** (works over USB bulk endpoints or Wi-Fi / PTP-IP). See the repo README's "USB debug / RAM peek" section.

## Risk

- A read that **faults** (bad address inside the guarded range, e.g. an unmapped hole) freezes the PTP task until a battery pull. Nothing is flashed or corrupted by that; it is a hang, not damage.
- The opcode is reachable by **any PTP peer on the active session**. If built-in Wi-Fi is enabled and paired, a Wi-Fi client can also issue it — the body cannot distinguish USB tether from PTP-IP at this layer. Treat a camera running this build as exposing its RAM to anything on its session.

## Files

| | |
|---|---|
| `D7200_0104.bin` | Firmware package, official name. SHA256 `3ac463cb06db00b52d7e6e03ac31b1f40ca04456a7d67b16b420eaf970b25e16` (not in git; rebuild it) |
| `diff-report.md` | Every changed byte, written by `nkfw.py build` (not in git) |
| Base | `D7200_0104.bin` SHA256 `68cc80ff6308ab1b8cd05d3d13efee5637a0abb384996e60d5e17ffe894e8cec` |
| Spec | `tools/patches/D7200_0104_usbpeek.json`. Pinned: `expected_sha256` `3ac463cb…25e16`. |
| Source | `tools/cave/d7200_0104_usbpeek.S` (sha256 `01ebbd6ff5bd50286b6bc72bcd4f721343428eb7a943e5ce37bcd60f5b13d646`) |
| Host tool | `tools/usbpeek.py` |

Rebuild it with `nkfw.py build fw/orig/D7200_0104.bin tools/patches/D7200_0104_usbpeek.json <outdir>`; the pinned `expected_sha256` proves a byte-identical result. The spec regenerates from the `.S` via `mkspec.py` (standalone, `--base-spec ''`).

## What changed

160 package bytes differ from the base.

| Where | Old → New |
|---|---|
| `0x901057f8` (12 B) in the vendor-op executor `FUN_90105740` | the `Operation_Not_Supported` fall-through → `b.w peek_entry` + `nop` padding |
| Cave `0x90275000..0x902750aa` (170 B, stock zero padding before the L1 page table) | zeros → `peek_entry` |

- **Cave map:** `0x90275000..0x902750aa`. Free of the movie patches' caves (`co64` `…5000..53ea`, `titles` `…7000..72c0`, `hourfield`/`hourauto` `…7800..78bc`), and well below the L1 page table at `0x90278000`.
- The hook validates the opcode, address and length; calls the stock memcpy into the shared buffer and the stock data-send helper; and replies `OK`, `Invalid_Parameter`, or `Incomplete_Transfer` (send failed). No PC-relative literal loads, no `blx`, no computed jumps (`mkspec.py`'s rules).

## Verification (from `nkfw.py build`)

- [x] output decodes and round-trips; package size, header, block table and trailer unchanged
- [x] block 0 (A) and block 1 (WMA co-processor) byte-identical — only the B block changes
- [x] every block CRC valid in the output
- [x] only the listed bytes and the B-block CRC differ (`c8cc` → `246d`)
- [x] encrypted diff offsets == decoded diff offsets
- [x] output SHA256 == spec `expected_sha256` (pinned); `nkfw.py selftest` gate 5 ALL PASS

Camera-proven over Wi-Fi (above). **No emulator test** exists for this patch (the `tests/` harness covers the co64/titles/hour routines, not the PTP executor hook).

## How to use

Flash this build, enable the camera's Wi-Fi (or connect USB), then:

```sh
python3 -I tools/usbpeek.py --wifi 192.168.1.1 --iface <nic> info
python3 -I tools/usbpeek.py --wifi 192.168.1.1 --iface <nic> peek 0x10000000 256
python3 -I tools/usbpeek.py --wifi 192.168.1.1 --iface <nic> repl   # persistent session
```

## How to revert

- Flash any feature build (e.g. `d7200-0104-xl-titles-hourauto`, SHA256 `083f7e45…56a7`) or Nikon's original 1.04 package. This build shares no patch sites with the movie builds, so swapping is clean.
- The patch only reads memory; it cannot have altered any recorded file.
