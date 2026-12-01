# D7200 1.04: `xl-titles` + movie time field in "auto" mode (remaining idle, elapsed recording, `01h23m`)

**Status: built 2026-11-30. Flashed by the owner 2026-11-30, and it works** (the build on the camera, confirmed by the owner 2026-12-01): remaining time while idle, elapsed while recording, about 1 s lag at start/stop (accepted).

This is `d7200-0104-xl-titles` plus one UI patch. It **replaces** the `xl-titles-hour` patch at the same site and cave, so it's an alternative to `xl-titles-hour`, not an addition to it. The movie live-view time widget now shows:

- **Not recording:** the remaining time, as before.
- **While recording:** the elapsed time of the current clip, counting up.
- **Format:** `HHhMMm` with two-digit hours from 1 h up (owner's choice: always the full 6 chars). Below 1 h it's the stock `MMmSSs`.

| Value | Stock / `xl-titles` | `xl-titles-hour` | **This build** |
|---|---|---|---|
| 9:00:00 | `540m00` | `9h00m` | **`09h00m`** |
| 8:40:59 | `520m59` | `8h40m` | **`08h40m`** |
| 1:00:00 | `60m00s` | `1h00m` | **`01h00m`** |
| 0:59:59 | `59m59s` | `59m59s` | `59m59s` (unchanged) |
| 0:00:05 | `00m05s` | `00m05s` | `00m05s` (unchanged) |

- The same text rules apply to remaining and elapsed. From 1 h up the seconds are dropped and minutes are rounded down.
- The `--m--s` placeholder path is untouched. So is the stock forced-`00m00s` state (`[+0xb8] != 0`), which always shows the stock text.

## Files

| | |
|---|---|
| `D7200_0104.bin` | Firmware package, official name. SHA256 `083f7e4582ec2d8446d9722bb1470f69c016c96eb49493029ed0c111d03556a7` |
| `diff-report.md` | Every changed byte, written by `nkfw.py build` |
| Spec | `tools/patches/D7200_0104_hq64_co64b_xl_titles_hourauto.json` = `D7200_0104_hq64_co64b_xl_titles.json` (unchanged) + this patch. Pinned: `expected_sha256` `083f7e45…56a7`. |
| Source | `tools/cave/d7200_0104_hourauto.S` (sha256 `4b25f020…7a7e`) |
| Test | `tmp/hourtest/hourauto_emu.py` |

## What changed (vs `xl-titles`)

| Where | Old | New |
|---|---|---|
| `0x9019e5ba` (12 B) in `FUN_9019e45c` | `str r1,[sp]; movs r1,#7; adr r2,"%02um%02us"; add r0,sp,#4; blx snprintf` | `b.w lvtime_hook` + 4 `nop` (never executed) |
| Cave `0x90277800..0x902778bc` (188 B, stock zero padding) | zeros | `lvtime_hook` + `put2` |
| B-block CRC | `c8cc` | `9187` |

- **183 package bytes differ from `xl-titles`** and 181 from `xl-titles-hour`. The site bytes are the same as in `xl-titles-hour`; only the cave and the CRC differ.
- **What the hook does:**
  1. `r4` is the LV status struct `0x102b97f4` on both stock paths to the site.
  2. **If `[r4+0xb8] == 0` and `[r4+0x68]` is not 0 and not 3 ("recording"):**
     - It reads the elapsed ms at `[0x100bda90]` and caps it at the clip limit `[0x101f0630+0x3c]`.
     - It cuts that to whole seconds (`umull` by `0x10624dd3`, `>> 38`, exact for every u32) and caps it at 65 535 s, like the stock u16 field.
     - It splits that into minutes and seconds (`umull` by `0x88888889`, `>> 37`, `mls`).
     - This is the same source and cap that Nikon's own writer of the elapsed property `0xef0d` uses (`0x90111db0`).
  3. **Otherwise** it keeps Nikon's remaining minutes (`r3`) and seconds (`r1`).
  4. It formats with digit loops into the same 8-byte stack buffer (`sp+4`), at most 6 chars + NUL, and resumes at `0x9019e5c6`. The stock code there still sets `buf[6] = 0` and draws through `FUN_9019ced6(0x34, 0x19, 7, buf, style)`.
- **Registers and memory:** it only **reads** RAM: two fixed addresses (privileged RW per the MMU table) and two struct bytes. It writes only the stock buffer. It uses `r0–r3`, `r12` and `lr`, the same caller-saved set the replaced `snprintf` call clobbers.
- **Longest text:** `18h12m` (u16 cap). With this build's 9:00:00 clip cap, the most you'll see is `09h00m`.
- **Cave layout:** co64 uses `0x90275000..0x902753ea`, titles `0x90277000..0x902772c0`, and this patch `0x90277800..0x902778bc`. There's no overlap.

## Verification

- **`mkspec.py`:** all PASS.
  - The site matches the firmware.
  - No stock branch lands inside it. The branches to its start, `0x9019e4c8`, `0x9019e4d0` and `0x9019e5b8`, are fine.
  - The cave was all zeros in stock.
  - Every branch goes to the cave or to `resume_lvtime`.
  - There are no literal loads, `blx` or computed jumps.
- **`nkfw.py build` gates:** all PASS.
- **`nkfw.py selftest`:** ALL PASS. Gate 5 rebuilds this spec and matches the pinned SHA.
- **`tmp/emutest.py`:** 47/47 PASS (co64/titles unaffected).
- **`tmp/hourtest/hourauto_emu.py <this package>`:** **292 157 / 292 157 PASS**. It runs the real B block from `0x9019e5ba` through the cave and the stock tail to `0x9019e5d0`, with the struct and both RAM words mapped. The cases:
  - **Idle (`+0x68` = 0 and = 3):** every u16 remaining value (2 × 65 536). Elapsed is set to junk, so it would show if it were used.
  - **`+0xb8` set while `+0x68` = 1:** every u16 remaining value (65 536), so the stock text wins.
  - **Recording (`+0x68` = 1):** every whole second 0..65 535 with a random ms part (65 536).
  - **Recording with `+0x68` = 2, 4, 5, `0x80`, `0xff`:** 2 000 each.
  - **Rounding edges:** 12 values, including `0xffffffff` ms → `18h12m`.
  - **Limit cap:** 20 000 random elapsed/limit pairs, plus one where the limit (9 h) is below elapsed.
  - **Each run checks:**
    - the text against a Python reference
    - `buf[6] == 0`
    - `r3` == the buffer address
    - `[sp]` == `r5`
    - `sp`, `r4–r7` unchanged
    - no stack writes outside `sp..sp+0xb`
    - **no RAM writes at all**
  - **Control:** the same test on `xl-titles-hour` FAILS (99 409 / 292 157), as it should: it has no elapsed, and it shows `1h23m`.

## Confidence

- **Code path and formatting:** high. It's emulated on every remaining value and every elapsed second. The frame, registers and RAM are checked.
- **Display (`h` glyph, 6 chars):** high. `xl-titles-hour` already showed `8h40m` on the camera, and stock draws 6-char texts here (`59m59s`).
- **That "recording" is detected right:** **medium.** This is the main thing to check on the camera. **Confirmed on the camera for normal start/stop** (2026-12-01).
  - `[0x102b97f4+0x68] ∉ {0,3}` = recording comes from Nikon's low-time warning code, which only warns in that state. It isn't proven.
  - **If it's wrong**, the field shows elapsed or remaining at the wrong moment: e.g. remaining all the time (looks like `xl-titles-hour` with `0`-padded hours), or elapsed `00m00s` while idle.
  - **What it can't do:** the patch only reads memory and only changes this text, so it can't affect recording.
- **Elapsed source `[0x100bda90]`:** medium-high. It's the same word, cap and rounding Nikon's own elapsed property uses. It's only read while "recording".
- **Redraw timing:** medium.
  - While recording, the remaining time changes every second, so the stock code redraws the field every second, and elapsed rides along.
  - Right at start/stop, it might keep the old text for up to a second.

## How to test (in order)

1. **Movie live view, idle.** Expect the remaining time, e.g. `03h48m` at 1080p59.94 on a big empty card, or `09h00m` at 25p.
   - **If it shows `00m00s` or a small counting value instead, the recording detection is wrong.** Stop and tell me what you see.
2. **Start recording.** Expect `00m00s`, `00m01s`, … counting up. It may need about a second to switch.
3. **Stop recording.** Expect the remaining time again, now lower by the clip just recorded (card space permitting).
4. **Optional:**
   - Record across a minute boundary (`00m59s` → `01m00s`).
   - If you have time, record across 1 h (`59m59s` → `01h00m`).
   - Pause or open the menu during recording if the camera allows it, and see what the field shows.
5. **Optional, HDMI out:** check that the same field behaves the same way. It's very likely the same OSD.

## How to revert

- **Previous build:** flash `d7200-0104-xl-titles-hour` (SHA256 `0e0ed3df…0c8c`): remaining only, `8h40m`.
- **Without the time-field patch:** `d7200-0104-xl-titles` (`40d65490…fa59`).
- **Older known-good:** `d7200-0104-long-titles` (`4253cf4b…b39b`).
- This patch only changes the display text. Recorded clips are unaffected either way.
