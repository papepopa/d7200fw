# D7200 1.04: `xl-titles` + hour field on the movie remaining-time display (`8h40m`)

**Status: built 2026-11-30. Flashed by the owner 2026-11-30, and it worked:** the movie LV remaining time showed `8h40m`. Superseded by `xl-titles-hourauto` (same site and cave).

This is `d7200-0104-xl-titles` (flashed) plus one small UI patch. The movie live-view remaining-time widget now shows hours while 1 h or more remains:

| Remaining | `xl-titles` (stock formatter) | **This build** |
|---|---|---|
| 9:00:00 | `540m00` (cut to 6 chars) | **`9h00m`** |
| 8:40:59 | `520m59` | **`8h40m`** |
| 1:00:00 | `60m00s` | **`1h00m`** |
| 0:59:59 | `59m59s` | `59m59s` (unchanged) |
| 0:00:00 | `00m00s` | `00m00s` (unchanged) |

- Below 1 h the text is **byte-identical** to stock.
- From 1 h up the seconds are dropped, as chosen by the owner. The minutes are rounded down, the same as stock.
- The `--m--s` placeholder path is untouched.

## Files

| | |
|---|---|
| `D7200_0104.bin` | Firmware package, official name. SHA256 `0e0ed3df06f08a9ad2909c2e27c28e96acc21f4514942b3d87d43f3d29ba0c8c` |
| `diff-report.md` | Every changed byte, written by `nkfw.py build` |
| Spec | `tools/patches/D7200_0104_hq64_co64b_xl_titles_hour.json` = `D7200_0104_hq64_co64b_xl_titles.json` (unchanged) + the hour field. Pinned: `expected_sha256` `0e0ed3df…0c8c`. |
| Source | `tools/cave/d7200_0104_hourfield.S` (sha256 `69795aca…9375`) |

## What changed (vs `xl-titles`)

| Where | Old | New |
|---|---|---|
| `0x9019e5ba` (12 B) in `FUN_9019e45c` | `str r1,[sp]; movs r1,#7; adr r2,"%02um%02us"; add r0,sp,#4; blx snprintf` | `b.w lvtime_hook` + 4 `nop` (never executed) |
| Cave `0x90277800..0x90277872` (114 B, stock zero padding) | zeros | `lvtime_hook` + `put2` |
| B-block CRC | `c8cc` | `902f` |

- **115 package bytes differ from `xl-titles`.** The B block differs in exactly three ranges: the site, the cave, and the CRC.
- **What the hook does:**
  - It takes the stock minutes (`r3`) and seconds (`r1`) from Nikon's own `/60` divide.
  - It writes the text with its own digit loop: no library calls, no division, no literal loads.
  - The text goes into the same 8-byte stack buffer (`sp+4`), at most 6 chars + NUL.
  - It then resumes at `0x9019e5c6`. The stock code there still sets `buf[6] = 0` and draws through `FUN_9019ced6(0x34, 0x19, 7, buf, style)`.
  - It uses only `r0–r3`, `r12` and `lr`: the same caller-saved set the replaced `snprintf` call clobbers (`lr` is saved by the function's `push`).
- **Longest possible text:** the source is a u16 (≤ 65 535 s), so it's `18h12m` (6 chars). With this build's 9:00:00 clip cap, the most you'll see is `9h00m`.
- **Cave layout:** co64 uses `0x90275000..0x902753ea`, titles `0x90277000..0x902772c0`, and this patch `0x90277800..0x90277872`. There's no overlap.

## Verification

- **`mkspec.py`:** all PASS.
  - The site matches the firmware.
  - No stock branch lands inside it. The three branches to its start, `0x9019e4c8`, `0x9019e4d0` and `0x9019e5b8`, are all fine.
  - The cave was all zeros in stock.
  - Every branch goes to the cave or to `resume_lvtime`.
  - There are no literal loads or `blx`.
- **`nkfw.py build` gates:** all PASS.
- **`nkfw.py selftest`:** ALL PASS. Gate 5 rebuilds this spec and matches the pinned SHA.
- **`tmp/emutest.py`:** 47/47 PASS. These are the co64/titles tests; they show nothing else moved.
- **`tmp/hourtest/hourfmt_emu.py pkg …`:** **65 536 / 65 536 PASS**. It runs the real B block of the built package from `0x9019e5ba` through the cave and the stock tail to `0x9019e5d0`, for every u16 seconds value, and checks:
  - the text against a Python reference
  - `buf[6] == 0`
  - `r3` == the buffer address
  - `[sp]` == `r5`
  - `sp`, `r4–r7` unchanged
  - no stack writes outside `sp..sp+0xb`

## Confidence

- **Code path and formatting:** high. It's emulated on every possible input, and the stock frame and registers are respected.
- **That it looks right on the camera:** medium-high. The one thing I couldn't check statically is whether the font of this widget (text style `0x34`) has an **`h`** glyph. **Resolved on the camera: it showed `8h40m`.**
  - Stock only ever draws digits, `m`, `s` and `-` here.
  - Other widgets on the same screen draw letters (`K`, `k`, `X`), but with other styles.
  - If `h` is missing, I'd expect a gap or box where the `h` should be (cosmetic). I can't rule out other renderer behaviour for an unknown glyph, but every UI string goes through the same generic renderer.

## How to test (in order)

1. **Movie live view, a mode with more than 1 h left** (on `xl-titles` every HQ mode has more than 1 h, card space permitting). Expect e.g. `3h48m` at 1080p59.94 with a big empty card, or `9h00m` at 25p.
   - **Check the `h` looks right.**
2. **A mode or card with less than 1 h left**, e.g. a nearly full card, or a FAT32 card at 1080p60 (8m08s). Expect the stock `MMmSSs`.
3. **Record a short clip.** The counter keeps working during recording. If the card space allows, watch it cross the 1 h boundary once (`1h00m` → `59m59s`).

## How to revert

- **Previous build:** flash `d7200-0104-xl-titles` (SHA256 `40d65490…fa59`). This patch only changes the display text.
- **Older known-good:** `d7200-0104-long-titles` (`4253cf4b…b39b`).
- Recorded clips are unaffected either way.
