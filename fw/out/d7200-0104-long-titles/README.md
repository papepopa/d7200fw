# D7200 1.04: HQ 64 Mbps + co64 v2b + 1.89× longer clips (new index layout) + menu titles ":3"

**Status: built 2026-11-30. Flashed by the owner 2026-11-30.**

- **Passed:**
  - test 1 (mic on, `DVC_3945`)
  - the 25p remaining-time display (135m50s)
  - test 2, **with the mic on** (`DVC_3947`: 35:57 at 59.94p, 129 303 frames, 15.5 GiB, 0 `co64` mismatches in both tracks)
  - test 3, 25p mic on (`DVC_3949`: 32:20, 11.5 GB, 0 `co64` mismatches in 4 042 + 4 042 chunks, both tracks 1939.800 s, the tail decodes)
  - in-camera delete of a > 4 GiB file (`DVC_3949`): the freed clusters match exactly (no `fsck` run)
- **Partly done:** test 5. A short clip plays in-camera (`DVC_3945`), and a FAT32 card shows 8m08s at 1080p60 (the guard's design value), but an actual FAT32 stop just under 4 GiB hasn't been recorded.
- **Superseded by** `d7200-0104-xl-titles` (very likely flashed by the owner at the end of 2026-11-30; this build is its revert target).

This is `d7200-0104-co64b-titles-normal` (the co64 write fix) plus a re-split of the per-clip index memory, so every movie mode records about **1.89× longer** before the index is full.

## Files

| | |
|---|---|
| `D7200_0104.bin` | Firmware package, official name. SHA256 `4253cf4bf1cf358dee80a0765ebc6e85f7cded7051b98e235c33a229b370b39b` |
| `diff-report.md` | Every changed byte, written by `nkfw.py build` |
| Spec | `tools/patches/D7200_0104_hq64_co64b_long_titles.json` = `D7200_0104_hq64_co64b_long.json` + titles. Pinned: `expected_sha256` `4253cf4b…b39b` (base `D7200_0104_hq64_co64b_long.json`: `24b3f4b2…95e0`). |
| Source | `tools/cave/d7200_0104_co64.S` (current) + `tools/cave/d7200_0104_titles.S`. The fix-only source is archived as `tools/cave/archive/d7200_0104_co64_v2b.S`. |

## New clip limits (High and Normal quality, all 30 slots)

| Frame rate | Stock HQ | Flashed `co64-titles` | **This build** |
|---|---|---|---|
| 59.94p | 10:00 | 29:59 | **56:40** |
| 50p | 10:00 | 35:50 | **67:50** |
| 29.97p | 20:00 | 59:50 | **113:20** |
| 25p | 20:00 | 71:50 | **135:50** |
| 23.976p | 20:00 | 74:50 | **141:40** |

These are still capped by free card space. On FAT32 every clip still stops just under 4 GiB.

## What changed

The index lists of a clip live in a fixed 0x3ed800-byte (3.93 MiB) writer struct. `FUN_900fe97a` hands out the space using 11 offsets in its literal pool at `0x900fecb4..0x900fecdc`, and this build changes those 11 words.

| List | Stock | New | Grows |
|---|---|---|---|
| video `stsz` | 108 000 | **204 000** | 1 per frame |
| video `ctts` | 108 000 | **204 000** | ≤ 1 per frame (0.67 measured) |
| video `stco` / `stss` | 18 000 each | **34 000** each | 1 per chunk / keyframe (1 per 24–30 frames measured) |
| video `stts` | 108 000 | 512 | **1 entry**: the duration is a per-writer constant (`writer+0x3bc`) |
| video `stsc` / `stsd` | 3 / 10 000 B | same | unchanged |
| audio `stco` / `stsc` | 16 891 each | **85 500** each | 1 per audio append, i.e. per audio chunk (Nikon sized them at 9.375/s, so 9 120 s) |
| audio `stts` | 84 459 | 512 | **1 entry**: the duration is a per-writer constant (`writer+0x3c0`) |
| audio `stsz` | 84 459 | 512 | **no table**: the live PCM append passes a constant sample size of 4 |
| audio `stsd` | 517 404 B | 6 928 B | 0x67 B written once (`FUN_900fcdec`) |

- **Where the space comes from:** the idle lists. Stock reserves 3.2 MB for lists that hold one entry each, or none.
- **Assembler guards:** the source refuses any table value past 203 850 frames (150 spare) or 9 000 s (audio, 120 s spare), and any layout that doesn't fit the struct.
- **Changed bytes vs `co64b-titles-normal`:** 11 layout words + 30 table words + the B-block CRC.

## Why it's safe (read-only dig, details in `notes/findings.md`)

- **Only one place sets the layout:**
  - All 11 offsets exist only in `FUN_900fe97a`'s literal pool (word and `movw` scans of B).
  - Every pointer store in the writer module happens inside `FUN_900fe97a`.
  - The other hits for the same struct offsets belong to unrelated structs.
  - The stray `108000`/`18000` constants elsewhere are unrelated value tables.
- **All users read the pointers:** the append, `moov` writer and edit code only reach the lists through pointers stored in the struct.
- **No bounds checks exist** (neither in stock nor here), so the capacities above are the only limit. They use Nikon's own worst-case ratios.
- **In-camera reader:** it copies `moov` into its own buffer, capped at 0x3ef704 B, and returns a clean error 6 if it's bigger. Files over 4 GiB are rejected anyway, by the `ftyp` check.
- **Emulator:** `tmp/idx2/layouttest.py` runs the patched `FUN_900fe97a`.
  - Stock reproduces 108 000 / 18 000 / 16 891 / 84 459, and fails against the new targets (control).
  - This build: no overlaps, every list reaches its target, the lists are zeroed. PASS.

## Verification

- **`nkfw.py build` gates:** all PASS.
- **`nkfw.py selftest`:** ALL PASS.
- **`tmp/emutest.py`:** 47/47 PASS (includes the ≤ 0xff B co64 write check).
- **`tmp/idx2/layouttest.py … 204000 85500`:** PASS.

## Confidence

- **Video side** (layout, video lists, table): **high**.
- **Audio side** (mic on): **medium-high**. Two things are inferred from code, not yet seen in a file:
  1. The live PCM append always uses the constant-size path, so audio `stsz` stays empty. The audio type comes from a mailbox message I didn't trace.
     - If that were wrong, a non-PCM audio type would spill out of the struct about 48 s into a clip.
     - The D7200 only records LPCM.
  2. Audio chunks stay at ≤ 9.375 per second. That's Nikon's own budget (16 891 for 30:01).
- **Test 1 below** checks both on a short clip, before anything long is recorded with the mic on.

## How to test (in order)

1. **Mic ON, ~20 s clip, any mode.** Give me the file to inspect read-only. I expect:
   - audio `stsz` with sample size 4 and no table
   - a few `stts`/`stsc` entries
   - audio chunks ≤ 9.375/s

   **Don't record long mic-on clips before this passes.**
2. **Mic off, 1080p59.94 HQ, past 30:01** (e.g. 35 min; a full 56:40 is ~27 GB on exFAT):
   - more than 108 000 frames
   - `co64`, plays and seeks in mpv/VLC
   - every `co64` entry matches the offsets rebuilt from `stsz`/`stsc` (I check this read-only with `tmp/co64dump.py`)
3. **Mic on, 25p, past 31 min:** plays with sound in sync to the end.
   - **`DVC_3947` (mic on, 59.94p, 35:57):** in-camera playback refuses it. That's expected: the in-camera reader rejects every file over 4 GiB, see "Why it's safe".
4. **Remaining-time display** on the movie screen for 25p/23.976p (3-digit minutes, e.g. 135m50s). It may look odd, but it's only cosmetic.
5. A short clip still plays in-camera. A FAT32 card still stops just under 4 GiB.

## How to revert

- **Fix only, old lengths:** flash `d7200-0104-co64b-titles-normal`.
- **Previous known-good:** `d7200-0104-hq64mbps` (SHA256 `1299ab8a…d250`).
- Either way, clips already recorded are unaffected.
