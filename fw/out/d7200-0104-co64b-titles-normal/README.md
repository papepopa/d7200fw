# D7200 1.04: HQ 64 Mbps + co64 v2b (co64 write fix) + long clips (High + Normal) + menu titles ":3"

**Status: built 2026-11-30. Flashed by the owner (reported 2026-12-01).** No camera results were recorded for this build on its own. Its v2b fix is camera-proven through `long-titles`, which carries the same fix (`DVC_3947`, `DVC_3949`: 0 `co64` mismatches in both tracks).

This is `d7200-0104-co64-titles-normal` with **one fix**: the `co64` chunk-offset table of clips over 4 GiB is now written correctly. Clip lengths are unchanged (108 000-frame limit). For the longer-clip build, see `d7200-0104-long-titles`.

## Files

| | |
|---|---|
| `D7200_0104.bin` | Firmware package, official name. SHA256 `9e66287d21f46560ded8103d02a61d9ed43c7ef9a8d75a34ff89b161511e225c` |
| `diff-report.md` | Every changed byte, written by `nkfw.py build` |
| Spec | `tools/patches/D7200_0104_hq64_co64b_normal_titles.json` = `D7200_0104_hq64_co64b_normal.json` + titles. Pinned: `expected_sha256` `9e66287d…225c` (base `D7200_0104_hq64_co64b_normal.json`: `0ac65571…0a74`). |
| Source | `tools/cave/archive/d7200_0104_co64_v2b.S` (sha256 `cdfa1020…77c6`, as recorded in the spec) + `tools/cave/d7200_0104_titles.S` |

## The bug this fixes

`DVC_3944.MOV` (29:59 at 1080p59.94, 12.6 GiB, recorded on the flashed `co64-titles`) would not play. All the video data is intact, but 3 584 of the 3 595 `co64` entries are junk.

- **Cause:** the cave routine `offs_emit` wrote the 64-bit offsets in 256 B batches from a stack buffer.
  - The cache copy `FUN_9013d058` sends anything over 0xff B to a DMA copy (`FUN_902549f4`), and that DMA copy doesn't clean the D-cache.
  - The stack (VA `0x10000000–0x11ffffff`) is write-back cached, so the DMA copy read stale RAM.
  - The last, short batch (88 B) took the CPU path, so it came out right.
- **Fix:** `CO64_BATCH` 32 → 16, so each batch is 128 B and always takes the CPU copy.
  - The stack frame shrinks from 296 B to 168 B.
  - An assembler `.error` now refuses any batch over 0xff B.
- **Affects:** every clip over 4 GiB (video and audio `co64` both go through `offs_emit`). Clips under 4 GiB (`stco`) were never affected.
- **Changed bytes:** 7 in the package vs `co64-titles-normal`: 5 instruction bytes in `offs_emit` (`sub sp`/`add sp` ×3, `cmp`, `movhi` immediates) plus 2 CRC bytes.

## Verification

- **`nkfw.py build` gates:** all PASS (round-trip, sizes, header/trailer, A and wireless blocks byte-identical, CRCs, only listed bytes differ).
- **`nkfw.py selftest`:** ALL PASS.
- **`tmp/emutest.py`:** 47/47 PASS. It gained a check that every `offs_emit` cache write is ≤ 0xff B.
  - Run on the old `co64-titles-normal`, that check FAILS (four 256 B writes), so it would have caught this bug.
  - The emulator still can't model the cache or the DMA engine. The real proof is a camera clip.

## Confidence

- **Diagnosis:** high. Batch-identical junk, DMA-routine return addresses inside the junk, the 0xff threshold, the correct 88 B tail, the MMU attributes.
- **Fix:** high. It uses the same CPU-copy path that every short stock write uses.

## How to test

1. Record one clip over 4 GiB on exFAT (about 9 min of 1080p HQ is enough).
2. On the PC, run `ffprobe` and play it in mpv/VLC, including seeking near the end.
   - Optional: give me the file and I'll compare every `co64` entry with offsets rebuilt from `stsz`/`stsc` (`tmp/co64dump.py`, read-only). It should report 0 mismatches.
3. A short clip still has the stock layout and plays in-camera.

## How to revert

Flash `d7200-0104-hq64mbps` (SHA256 `1299ab8a…d250`) or the stock C 1.04 package. Clips already recorded are unaffected either way.
