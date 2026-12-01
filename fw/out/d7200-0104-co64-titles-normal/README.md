# D7200 1.04: HQ 64 Mbps + co64 v2 + long clips (High AND Normal quality) + menu titles ":3"

**Status: built 2026-11-30. Flashed by the owner (reported 2026-12-01). Has the same co64 write bug as `co64-titles`: don't flash it again.** Clips over 4 GiB get a broken `co64` table (camera-confirmed on `DVC_3944.MOV` with `co64-titles`, the same co64 code). The fixed equivalent is `co64b-titles-normal`.

This is the build `d7200-0104-co64-titles` (flashed 2026-11-30; it has the co64 write bug, camera-confirmed on `DVC_3944.MOV`) with one change: **every slot of the clip-length table** is raised, Normal quality included.

## Files

| | |
|---|---|
| `D7200_0104.bin` | Firmware package, official name. SHA256 `120e0a2c5e6fdbb4b9c3857ff28406839e039467f8029b97e1ada641c74a2b48` |
| `diff-report.md` | Every changed byte, written by `nkfw.py build` |
| Spec | `tools/patches/D7200_0104_hq64_co64_normal_titles.json` (pinned) = `D7200_0104_hq64_co64_normal.json` (HQ64 + co64 v2 + full table, pinned) + titles. Source: `tools/cave/d7200_0104_co64.S` + `tools/cave/d7200_0104_titles.S`. The flashed build's co64 source is archived as `tools/cave/archive/d7200_0104_co64_v2a.S`. |

## Difference from the flashed `d7200-0104-co64-titles`

**Only the clip-length table and the B CRC differ** (62 bytes, checked byte by byte). All code is identical.

| Frame rate | High quality | Normal quality (stock → new) |
|---|---|---|
| 59.94p (1080p 1.3× / 720p) | 29:59 (as flashed) | 20:00 / 29:59 → 29:59 |
| 50p (1080p 1.3× / 720p) | 35:50 (as flashed) | 20:00 / 29:59 → 35:50 |
| 29.97p (1080p, 640×424) | 59:50 (640×424 HQ: 29:59 → 59:50) | 29:59 → 59:50 |
| 25p (1080p, 640×424) | 71:50 (640×424 HQ: 29:59 → 71:50) | 29:59 → 71:50 |
| 23.976p (1080p) | 74:50 (as flashed) | 29:59 → 74:50 |

- **The rule:** every slot stays just under the 108 000-frame per-clip index limit for its frame rate, with ≥ 150 frames spare. The source refuses anything more at assembly time.
- **Slots for combinations the D7200 doesn't offer** (e.g. 720p 30p) get the same rule; that's harmless.
- **Card types:** the limits apply on any card. On FAT32 the free-space cap still stops each clip before 4 GiB. Normal quality is lower bitrate, so it runs longer there than HQ.

## Verification

- **`mkspec.py`:** all checks PASS (11 code sites, 1 data site = the whole 120-byte table, the 513-branch sweep, decode/branch checks).
- **Build:** `nkfw.py build` passes every gate. `selftest` is ALL PASS, and it now rebuilds and checks all 7 pinned D7200 specs.
- **Emulator** (`tmp/emutest.py` on this package): 45/45 PASS.

## Confidence

The same as the flashed build (see its README). The table change itself is very low risk: it's the same mechanism as the flashed HQ values, which you have already seen on the camera (71m50s shown at 25p).

## How to test

1. In Normal quality, check that the remaining time shows the new maximum for each frame rate (card permitting).
2. Optional: a long Normal-quality take past 29:59 at 25p, 24p or 30p on exFAT. The file should play on a computer.

Everything else: see `fw/out/d7200-0104-co64-titles/README.md`.

## How to revert

- **Previous build:** `fw/out/d7200-0104-co64-titles/D7200_0104.bin` (`ff139142…4b20`).
- **HQ64 only:** `fw/out/d7200-0104-hq64mbps/D7200_0104.bin` (`1299ab8a…d250`).
- **Stock:** `fw/orig/D7200_0104.bin`.
