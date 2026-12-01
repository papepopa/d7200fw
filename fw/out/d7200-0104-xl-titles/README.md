# D7200 1.04: HQ 64 Mbps + co64 v2b + ~4× longer clips (6-block writer struct) + menu titles ":3"

**Status: built 2026-11-30. Flashed by the owner (confirmed 2026-12-01).** It showed `520m05s` remaining at 25p, which only this build family can show. Its test plan items below weren't reported one by one; the later `xl-titles-hour` / `-hourauto` builds sit on top of it and work. Superseded by `xl-titles-hourauto`.

This is `d7200-0104-long-titles` (flashed and camera-tested) with a bigger per-clip index: the writer struct grows from `0x3ed800` (3.93 MiB) to **`0xf2b800` (15.2 MiB)**, so every movie mode records about **4× longer** before the index is full. This is "3b" in the notes; the owner chose the 6-block size.

## Files

| | |
|---|---|
| `D7200_0104.bin` | Firmware package, official name. SHA256 `40d6549039f6c978ac258de783247041bfa1ed5105c6fb6db0f90fa6e477fa59` |
| `diff-report.md` | Every changed byte, written by `nkfw.py build` |
| Spec | `tools/patches/D7200_0104_hq64_co64b_xl_titles.json` = `D7200_0104_hq64_co64b_xl.json` + titles. Pinned: `expected_sha256` `40d65490…fa59` (base `D7200_0104_hq64_co64b_xl.json`: `a4622963…e734`). |
| Source | `tools/cave/d7200_0104_co64.S` (current) + `tools/cave/d7200_0104_titles.S`. The `long-titles` source is archived as `tools/cave/archive/d7200_0104_co64_long.S` (sha256 `ed3e194a…`). |

## New clip limits (High and Normal quality, all 30 slots)

| Frame rate | Stock HQ | `long-titles` (flashed) | **This build** |
|---|---|---|---|
| 59.94p | 10:00 | 56:40 | **3:48:30** |
| 50p | 10:00 | 67:50 | **4:33:50** |
| 29.97p | 20:00 | 113:20 | **7:37:00** |
| 25p | 20:00 | 135:50 | **9:00:00** |
| 23.976p | 20:00 | 141:40 | **9:00:00** |

- **Free card space still caps every clip.** At HQ 64 Mbps that's about 27–29 GB per hour, so 9 h is about 250 GB.
- **FAT32 is unchanged:** every clip still stops just under 4 GiB (8:08 at 1080p60 with the mic on).
- **The 9:00:00 cap is a precaution.** It keeps every clip length in seconds under 32 767. No 16-bit seconds counter is known, but none has been ruled out either. It only costs 25p and 23.976p about 10–20 min.

## What changed (vs `long-titles`)

| Where | Stock / `long-titles` | New |
|---|---|---|
| Writer struct size literal `0x900fecb0` (memset size in `FUN_900fe97a`) | `0x3ed800` | `0xf2b800` |
| Default size of buffer 2 (record writer), `0x90caaa84` | 4 MiB | `0xf2b800` |
| Default size of buffer 10 (edit/trim writer), `0x90caaaa4` | 4 MiB | `0xf2b800` |
| 11 layout words `0x900fecb4..0x900fecdc` | 204 000 frames / 85 500 audio chunks | **822 000 frames / 305 000 audio chunks** |
| Clip-length table `0x902fdd98` (30 slots) | see above | see above |

- **Changed bytes vs `long-titles`:** the struct size word, the layout words that changed, 120 B of clip table, 2 × 2 B of buffer sizes, and the B-block CRC.
- **Both writers must grow.** `FUN_900fe97a` clears the whole struct size for either writer, so growing only the record buffer would make every in-camera trim overwrite memory.
- **Layout:** the same worst-case ratios as before (video `stco`/`stss` 1 per 6 frames, audio at Nikon's 9.375 chunks/s), with 43 KB spare at the end of the struct.
- **Assembler guards** in the source refuse:
  - a clip over the frame limit (822 000 − 150)
  - a clip over the audio limit (32 400 s; the lists hold 32 533 s)
  - a clip over 9:00:00
  - a layout that doesn't fit
  - a struct bigger than 6 memory blocks

## Memory (read-only dig; details in `notes/findings.md`, "3b memory dig")

- **Only two writer structs exist:** the record writer (buffer 2) and the edit/trim writer (buffer 10), each allocated from the default-size table. The writer itself never sees its buffer size; the struct literal is its only limit.
- **The buffers come from memory class 0x12:** 136 blocks of 2.53 MiB (`0x287400`), fixed at boot. Allocations round up to whole blocks.
  - Stock 4 MiB already takes 2 blocks. The new size takes exactly 6, so it's **+4 blocks per mode**.
  - Record start goes from 36 → 40 blocks. Playback/edit entry goes from 96 → 100 blocks.
  - The worst combination I know of in movie mode is live view's 146 MiB sub-pool (58 blocks) + record (40) = 98 of 136.
- **If memory runs out:**
  - Record start: recording just doesn't start (clean failure).
  - Playback/edit entry: each table buffer falls back to another memory class (safe). But 6 small extras allocated after them, and the remote (Wi-Fi/USB) module, don't check for failure and would crash.
- **Not known statically:**
  - how much class 0x12 the still/burst pipeline holds during movie live view, or right after a burst
  - which live-view mode carves the 146 MiB sub-pool

  Hence the test plan below.

## Verification

- **`nkfw.py build` gates:** all PASS.
- **`nkfw.py selftest`:** ALL PASS, including gate 5 for both new specs.
- **`tools/cave/mkspec.py`:** all checks PASS (16 sites: 11 code, 5 data).
  - Negative tests: a clip over 9:00:00 and a struct over 6 blocks are both refused by the assembler.
- **`tmp/emutest.py`:** 47/47 PASS.
- **`tmp/idx3/layouttest.py … 822000 305000`:** PASS. It runs the patched `FUN_900fe97a` on the 15.2 MiB struct, and the struct size is read from the package.
  - No overlaps, every list reaches its target, the lists are zeroed.
  - Control: `long-titles` fails against the new targets.

## Confidence

- **Layout and clip table:** high. Same mechanism as `long-titles`, which is camera-proven:
  - `DVC_3947`: 59.94p with the mic on, 35:57, 0 `co64` mismatches
  - `DVC_3949`: 25p with the mic on, 32:20, 0 mismatches, in sync
- **Memory:** medium-low risk. +4 blocks with ~38 spare in the worst known case, but the still/burst and remote users can't be measured statically.

## How to test (in order)

1. **Recording starts and stops normally** in movie mode, at any frame rate, mic on.
   - The remaining time should show the new limit, e.g. about 540 min at 25p, unless the card is smaller.
   - **If recording refuses to start**, that's the out-of-memory case: revert (below) and tell me.
2. **A short clip plays in-camera** (under 4 GiB). Then **trim it in-camera** (playback → edit movie → choose start/end point → save). That uses the enlarged trim writer.
3. **Memory stress:**
   - Shoot a burst of stills (e.g. 10+ RAW), and start a movie right away while the card light is still on.
   - Then do the same with Wi-Fi/SnapBridge connected, if you use it.
   - Also open playback right after a burst.
   - Recording and playback should both just work.
4. **Long clip past 56:40 at 59.94p** (e.g. 60–70 min, mic on), on exFAT. It should have more than 204 000 frames.
   - Give me the file: I check it read-only with `tmp/ilvcheck.py` (0 `co64` mismatches, both tracks the same length).
5. **Optional:** a really long take (hours) with the dummy battery. Card size will probably end it first.
   - Stopping writes a bigger index (up to ~15 MB), so a very long clip may take a few seconds longer to close.

## How to revert

- **Previous known-good:** `d7200-0104-long-titles` (SHA256 `4253cf4b…b39b`, flashed and camera-tested).
- **Fix only, old lengths:** `d7200-0104-co64b-titles-normal` (`9e66287d…225c`).
- **Smaller fallbacks** (not built): 4 blocks (`0xa1d000`, ~2.5×) or 3b-lite (`0x50e800`, 0 extra memory, ~1.29×).
- Clips already recorded are unaffected either way.
