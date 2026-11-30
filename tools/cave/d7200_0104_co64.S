@ d7200_0104_co64.S: co64 v2 (MOV files > 4 GiB on exFAT, longer HQ clips) + FAT32 guard,
@ Nikon D7200 C 1.04 B firmware.
@ spec-name: co64 v2b (co64 write fix) + ~4x clips via a 6-block writer struct and index layout (High + Normal) + FAT32 guard (D7200 1.04 cave)
@ spec-notes: exFAT: the stock 0xFBFFFFFF (~3.94 GiB) writer size cap is replaced by a 64-bit free-space limit (tagged 4 MiB units in writer+0x398, checked against the 64-bit cache position); MOV clips past 4 GiB get a 64-bit mdat header, 64-bit flush and moov seeks, and co64 chunk offsets; clips under 4 GiB keep the stock layout. Writer index layout (FUN_900fe97a literal pool) re-split: the never-used video stts / audio stts / audio stsz / audio stsd space goes to the growing lists, and the writer struct grows from 0x3ed800 to 0xf2b800 B (= 6 blocks of memory class 0x12, block 0x287400): struct size literal 0x900fecb0 plus the default buffer sizes of the record writer (index 2, 0x90caaa84) and the edit/trim writer (index 10, 0x90caaaa4), both 4 MiB -> 0xf2b800. The video lists hold 822 000 frames (was 108 000) and the audio lists 305 000 chunks (~32 530 s at Nikon's 9.375 chunks/s; was 16 891 = 30:01). Clip-length table (High and Normal quality, all 30 slots) raised to just under the new limits, every clip capped at 9:00:00 (59.94p 3:48:30, 50p 4:33:50, 29.97p 7:37:00, 25p and 23.976p 9:00:00). FAT32 and anything not proven exFAT keep the stock cap; the clip-limit free space is capped at 0xF0000000 on non-exFAT. v2b: co64 offsets are written in 128 B batches (v2/v2a used 256 B, which the cache sends through a DMA copy that is not D-cache coherent -> stale co64 table, camera-confirmed on DVC_3944). NOT camera-tested.
@
@ Design: notes/findings.md, "co64 design v1", "FAT32 guard design", "every recording-length limit" and
@ "co64 write fix + index layout", "3b memory dig" and "3b target fixed at 6 blocks".
@ Built by tools/cave/mkspec.py. NOT FLASHED, NOT CAMERA-TESTED.
@
@ How this file is laid out
@   One .text section that stands for the B block: section offset == B offset, VA = B_VA + offset.
@   Every branch target is a label in this one section, so llvm-mc resolves all bl/b.w itself
@   (no relocations, no linker). Firmware functions are symbols at fixed offsets (FW macro).
@   Patch sites come first, in address order (.org only moves forward), then the cave code.
@   Nothing between the sites is used: mkspec.py takes only the site_<x>..site_<x>_end ranges
@   and cave_start..cave_code_end from the flat binary.
@
@ SITE lines are also read by mkspec.py:  SITE <name>, <va>, <len>, <fn_start>, <fn_end>  @ orig <hex> | <why>
@ The orig hex is what this source expects at that address; mkspec.py checks it against the firmware.
@ fn_start..fn_end is the stock function holding the site; mkspec.py checks that no stock branch
@ in it lands strictly inside the site.
@
@ ABI: AAPCS. r0-r3, r12 are scratch; r4-r11 are preserved; sp stays 8-byte aligned at every bl.
@ All firmware helpers called here are Thumb (each FW line names a stock bl to it as a witness).

        .syntax unified
        .thumb
        .text

        .set    B_VA,     0x90020000            @ B block load address
        .set    CAVE_LO,  0x90275000            @ code cave: zero padding before the L1 page table
        .set    CAVE_HI,  0x90277000            @ co64's part of the cave (0x90277000.. is the titles patch;
                                                @ the L1 page table starts at 0x90278000)

        .set    CACHE_CTX, 0x100f09a0           @ write cache: +0 lock handle, +4 initialised flag
        .set    VOLTAB,    0x103ffee0           @ FS volume table, 2 x 0x88: +0xc name, +0x38 state, +0x3d type
        .set    CAP,       0xF0000000           @ FAT32 free-space cap (3.75 GiB)
        .set    CO64_BATCH, 16                  @ co64 entries per cache write (8 B each, on the stack).
                                                @ MUST stay <= 31: FUN_9013d058 hands copies > 0xff B to a
                                                @ DMA copy (FUN_902549f4) that skips the D-cache, and the
                                                @ stack is cached -> stale co64 data (DVC_3944, batch 32).
        .set    MOVIE_PATH, 0x1038bac0          @ path of the movie being recorded ("A:\..."), opened by
                                                @ FUN_9008a0e6 just before FUN_902533f6 -> FUN_90253fc8
        .set    STOCK_CAP, 0xFBFFFFFF           @ stock writer size cap (FUN_90253fc8)
        .set    BIG_TAG,   0xFC000000           @ tagged writer limit: 0xFC000000 | (free bytes >> 22)
        .if CO64_BATCH * 8 > 0xff
        .error "CO64_BATCH * 8 must be <= 0xff (DMA copy is not cache-coherent)"
        .endif
        .set    FRAME_MAX, 821850               @ video index arrays hold VFRAMES = 822 000 frames; keep >= 150 spare
        .set    AUDIO_MS_MAX, 32400000          @ audio lists hold ACHUNKS = 305 000 chunks = 32 533 s at 9.375/s; keep 133 s spare
        .set    CLIP_MS_MAX, 32400000           @ 9:00:00: keeps every clip length in seconds < 32 767 (precaution: no
                                                @ 16-bit seconds count is known, but none has been ruled out either)

        .set    FOURCC_FTYP, 0x66747970         @ 'ftyp'
        .set    FOURCC_QT,   0x71742020         @ 'qt  '
        .set    FTYP_MINOR,  0x20070900         @ stock minor version
        .set    FOURCC_MDAT, 0x6d646174         @ 'mdat'
        .set    FOURCC_CO64, 0x636f3634         @ 'co64'

b_base:                                         @ B offset 0

@ ------------------------------------------------------------------ macros

        .macro FW name, va, witness             @ firmware function at \va; \witness = a stock bl/b.w to it
        .set    \name, b_base + (\va - B_VA)
        .set    witness_\name, \witness
        .endm

        .macro SITE name, va, len, fn_start, fn_end
        .org    \va - B_VA
site_\name:
        .set    sitelen_\name, \len
        .set    sitefn_\name, \fn_start
        .set    sitefnend_\name, \fn_end
        .endm

        .macro ENDSITE name
site_\name\()_end:
        .endm

        .macro DSITE name, va, len              @ data site: checked like a SITE, but not decoded as code
        .org    \va - B_VA
site_\name:
        .set    sitelen_\name, \len
        .set    sitedata_\name, 1
        .endm

        .macro CLIPMS ms, num, den              @ clip length (ms) for a mode at num/den fps
        .if ((\ms) * (\num)) / ((\den) * 1000) > FRAME_MAX
        .error "clip length exceeds the video index limit (FRAME_MAX)"
        .endif
        .if (\ms) > AUDIO_MS_MAX
        .error "clip length exceeds the audio index limit (AUDIO_MS_MAX)"
        .endif
        .if (\ms) > CLIP_MS_MAX
        .error "clip length exceeds 9:00:00 (CLIP_MS_MAX)"
        .endif
        .word   \ms
        .endm

        .macro MOV32 rd, val
        movw    \rd, #((\val) & 0xffff)
        movt    \rd, #(((\val) >> 16) & 0xffff)
        .endm

        .macro STBE rt, off                     @ store \rt big-endian at [sp + \off] (clobbers \rt)
        rev     \rt, \rt
        str     \rt, [sp, #\off]
        .endm

        .macro LDBE rd, rp                      @ \rd = be32 at [\rp], \rp += 4; any alignment; uses r12
        ldrb    \rd, [\rp], #1
        ldrb    r12, [\rp], #1
        orr     \rd, r12, \rd, lsl #8
        ldrb    r12, [\rp], #1
        orr     \rd, r12, \rd, lsl #8
        ldrb    r12, [\rp], #1
        orr     \rd, r12, \rd, lsl #8
        .endm

@ ------------------------------------------------------------------ firmware functions (all Thumb)

        FW FUN_900f8fb8, 0x900f8fb8, 0x900f91a8 @ cache slot lookup (&obj_out, fd) -> 1 found
        FW FUN_900f92cc, 0x900f92cc, 0x900f91e0 @ cache flush (obj)
        FW FUN_90126332, 0x90126332, 0x900fe7fc @ cache write (h, buf, len, outcount) -> 1 ok
        FW FUN_90126448, 0x90126448, 0x900f919e @ lock (handle, -1) -> 0 failed
        FW FUN_90126458, 0x90126458, 0x900f91b0 @ unlock (handle)
        FW FUN_9012635c, 0x9012635c, 0x900fe7e6 @ stock 32-bit seek (h, lo, hi) -> 1 ok
        FW FUN_90129e30, 0x90129e30, 0x90129e76 @ slot -> drive name ("A:" / "B:"); leaf, r0-r1 only
        FW FUN_9016f982, 0x9016f982, 0x900fe0d6 @ memcpy (dst, src, n) -> dst
        FW FUN_9016f9cc, 0x9016f9cc, 0x900fe7d2 @ store be32 (dst, val)
        FW FUN_9016fa2c, 0x9016fa2c, 0x900fd3de @ load be32 (src) -> val
        FW FUN_901ad234, 0x901ad234, 0x90250002 @ FS seek64 (fd, -, r3:r2 off, [sp] whence, [sp+4] int64 *pos) -> !0 ok
        FW FUN_901b4024, 0x901b4024, 0x90111c1c @ card free bytes (info, 0) -> r1:r0

        @ resume_<site> = end of that site; mkspec.py allows b.w there and checks the address
        .set    resume_mdat, b_base + (0x900fe7c4 - B_VA)      @ FUN_900fe7c0 after its first 4 bytes
        .set    resume_sizechk, b_base + (0x9016faa8 - B_VA)   @ FUN_9016faa2 after its first 6 bytes

@ ------------------------------------------------------------------ patch sites (address order)

        @ FUN_900f9374 (cache block -> disk): the 32-bit 'mla' + seek become one 64-bit seek.
        @ r5 = cache object, r4 = block descriptor; r0 (1 ok / 0 fail) feeds the stock 'cbz r0' at 0x900f9392.
        SITE flush, 0x900f9380, 18, 0x900f9374, 0x900f93d0      @ orig ea68d4e9001001fb0201a86800222cf0c8ff | write-cache flush seeks 64-bit: mov r0,r5; mov r1,r4; bl flush_seek64; nop x5
        mov     r0, r5
        mov     r1, r4
        bl      flush_seek64
        nop
        nop
        nop
        nop
        nop
        ENDSITE flush

        @ FUN_900fd3d2 (moov writer): the seek to the moov start.
        SITE moov, 0x900fd3ea, 4, 0x900fd3d2, 0x900fd994        @ orig 28f0b7ff | moov seek: bl FUN_9012635c -> bl moov_seek (64-bit when the large head is in use)
        bl      moov_seek
        ENDSITE moov

        @ Video stco/co64 entries: r6 = header pointer (set at 0x900fd69e).
        SITE vemit, 0x900fd6b8, 6, 0x900fd3d2, 0x900fd994       @ orig 002328f03afe | video chunk offsets: movs r3,#0; bl FUN_90126332 -> mov r3,r6; bl offs_emit
        mov     r3, r6
        bl      offs_emit
        ENDSITE vemit

        @ Audio stco/co64 entries: r6 = header pointer (set at 0x900fd92c).
        SITE aemit, 0x900fd946, 6, 0x900fd3d2, 0x900fd994       @ orig 002328f0f3fc | audio chunk offsets: movs r3,#0; bl FUN_90126332 -> mov r3,r6; bl offs_emit
        mov     r3, r6
        bl      offs_emit
        ENDSITE aemit

        @ Audio stco header build in FUN_900fd994: memcpy(writer+0x378, sp, 12).
        SITE ahdr, 0x900fdb5c, 4, 0x900fd994, 0x900fdeba        @ orig 71f011ff | audio stco header: bl memcpy -> bl offs_hdr (stco -> co64 if offsets wrapped)
        bl      offs_hdr
        ENDSITE ahdr

        @ Video stco header build in FUN_900fdeba: memcpy(writer+0x1fc, sp, 12).
        SITE vhdr, 0x900fe0d6, 4, 0x900fdeba, 0x900fe526        @ orig 71f054fc | video stco header: bl memcpy -> bl offs_hdr (stco -> co64 if offsets wrapped)
        bl      offs_hdr
        ENDSITE vhdr

        @ FUN_900fe7c0 entry ('push {r4,r5,r6,lr}; movs r4,r0'): mdat header writer.
        SITE mdat, 0x900fe7c0, 4, 0x900fe7c0, 0x900fe80c        @ orig 70b50400 | mdat header: b.w mdat_hdr (32-byte large head when the data ends past 4 GiB)
        b.w     mdat_hdr
        ENDSITE mdat

        @ Writer index layout: FUN_900fe97a carves the per-clip index arrays out of the WR_SIZE-byte (stock 0x3ed800)
        @ writer struct with these 11 literal offsets (its only users; no other code hard-codes them).
        @ Stock split: video lists 108 000 frames, audio lists 16 891 chunks / 84 459 packets, plus space
        @ that is never filled: video stts and audio stts get one entry per duration change and the
        @ duration is a per-writer constant (writer+0x3bc / +0x3c0) -> 1 entry; audio stsz stays a constant
        @ sample size (live PCM append passes size 4); audio stsd takes 0x67 B (FUN_900fcdec).
        @ New split, worst-case growth (same ratios as stock): video stsz 4 B + ctts 8 B per frame,
        @ video stco + stss 4 B each per 6 frames, audio stco 4 B + stsc 12 B per chunk.
        .set    WR_SIZE,   0xf2b800             @ writer struct size: 6 blocks of memory class 0x12 (was 0x3ed800 in 4 MiB = 2 blocks)
        .set    C12_BLOCK, 0x287400             @ class 0x12 block size (FUN_900e7152 of the boot descriptor, x2)
        .set    VFRAMES,   822000               @ video frames (stsz, ctts)
        .set    VCHUNKS,   137000               @ video chunks / keyframes (stco, stss) = VFRAMES / 6
        .set    ACHUNKS,   305000               @ audio chunks (stco, stsc)
        .if WR_SIZE > 6 * C12_BLOCK
        .error "writer struct is bigger than 6 class-0x12 blocks"
        .endif
        .if VCHUNKS * 6 != VFRAMES
        .error "VCHUNKS must be VFRAMES / 6"
        .endif
        .set    L_VSTTS,   0x858                @ video stts, fixed in code (add #0x858): 512 entries
        .set    L_VSTSC,   L_VSTTS + 512 * 8    @ video stsc 0x24 B; video stsz = L_VSTSC + 0x24 (in code)
        .set    L_VSTCO,   L_VSTSC + 0x24 + VFRAMES * 4
        .set    L_CTTS,    L_VSTCO + VCHUNKS * 4
        .set    L_STSS,    L_CTTS + VFRAMES * 8
        .set    L_VSTSD,   L_STSS + VCHUNKS * 4
        .set    L_MISC,    L_VSTSD + 10000      @ video stsd keeps its 10 000 B
        .set    L_ASTTS,   L_MISC + 0x4a4       @ misc block keeps 0x4a4 B (+0x40/+0x80/+0x94/+0xa4 derived in code)
        .set    L_ASTSC,   L_ASTTS + 512 * 8    @ audio stts: 512 entries
        .set    L_ASTCO,   L_ASTSC + ACHUNKS * 12
        .set    L_ASTSZ,   L_ASTCO + ACHUNKS * 4
        .set    L_ASTSD,   L_ASTSZ + 512 * 4    @ audio stsz: 512 entries (constant size, never a table for PCM)
        .if WR_SIZE - L_ASTSD < 0x1000          @ audio stsd + slack up to the struct end
        .error "index layout does not fit the writer struct (WR_SIZE)"
        .endif
        DSITE wrsize, 0x900fecb0, 4     @ orig 00d83e00 | writer struct size (FUN_900fe97a memset/limit literal): 0x3ed800 -> 0xf2b800 (6 class-0x12 blocks)
        .word   WR_SIZE
        ENDSITE wrsize
        DSITE layout, 0x900fecb4, 44    @ orig 3c1722007c3023008c572300305c230088ab2d004cc3300038cb3100e4f2360058370d00fcce13003ce81400 | writer index layout (FUN_900fe97a literals): video lists 108 000 -> 822 000 frames, audio lists 16 891 -> 305 000 chunks
        .word   L_STSS                  @ 0x900fecb4 -> +0x234 video stss   (orig 0x22173c)
        .word   L_VSTSD                 @ 0x900fecb8 -> +0x1b8 video stsd   (orig 0x23307c)
        .word   L_MISC                  @ 0x900fecbc -> +0x410/+0x418/+0x2e4/+0x318 (orig 0x23578c)
        .word   L_ASTTS                 @ 0x900fecc0 -> +0x348 audio stts   (orig 0x235c30)
        .word   L_ASTSC                 @ 0x900fecc4 -> +0x35c audio stsc   (orig 0x2dab88)
        .word   L_ASTCO                 @ 0x900fecc8 -> +0x388 audio stco   (orig 0x30c34c)
        .word   L_ASTSZ                 @ 0x900feccc -> +0x374 audio stsz   (orig 0x31cb38)
        .word   L_ASTSD                 @ 0x900fecd0 -> +0x334 audio stsd   (orig 0x36f2e4)
        .word   L_VSTSC                 @ 0x900fecd4 -> +0x1e0 video stsc, +0x1f8 video stsz = +0x24 (orig 0xd3758)
        .word   L_VSTCO                 @ 0x900fecd8 -> +0x20c video stco   (orig 0x13cefc)
        .word   L_CTTS                  @ 0x900fecdc -> +0x220 video ctts   (orig 0x14e83c)
        ENDSITE layout

        @ FUN_90111b84 (per-card free bytes for the clip limit): r6 = slot at this point.
        SITE guardarg, 0x90111c18, 2, 0x90111b84, 0x90111c4a    @ orig 0021 | FAT32 guard: movs r1,#0 -> mov r1,r6 (pass the slot)
        mov     r1, r6
        ENDSITE guardarg

        SITE guardcall, 0x90111c1c, 4, 0x90111b84, 0x90111c4a   @ orig a2f002fa | FAT32 guard: bl FUN_901b4024 -> bl movie_free_guard
        bl      movie_free_guard
        ENDSITE guardcall

        @ FUN_9016faa2(writer, n) -> 1 if the file would outgrow writer+0x398 (every writer append checks).
        SITE sizechk, 0x9016faa2, 6, 0x9016faa2, 0x9016face   @ orig 48b1d0f89823 | writer size check: cbz r0; ldr.w r2,[r0,#0x398] -> b.w size_check (64-bit check for tagged exFAT limits)
        b.w     size_check
        nop
        ENDSITE sizechk

        @ FUN_90253fc8 (live-recording writer config): free bytes r7:r5 > STOCK_CAP, stock caps at STOCK_CAP.
        SITE limit, 0x90254010, 4, 0x90253fc8, 0x9025404c     @ orig 6ff08061 | writer size limit: mvn r1,#0x4000000 -> bl big_limit (tagged 64-bit limit on exFAT with >= 4 GiB free)
        bl      big_limit
        ENDSITE limit

@ ------------------------------------------------------------------ cave code

        .org    CAVE_LO - B_VA
cave_start:

@ flush_seek64(cache r0, blk r1) -> r0 = 1 ok / 0 fail
@ Seeks the file to blk.index * cache.blocksize + blk.start as a 64-bit offset.
@ cache+0x08 = fd, cache+0x0c = block size; blk+0 = block index, blk+4 = start within the block.
        .p2align 2
        .thumb_func
flush_seek64:
        push    {r4, lr}
        sub     sp, #16                         @ [sp] whence, [sp+4] &pos, [sp+8..15] pos
        ldr     r2, [r0, #0xc]                  @ block size
        ldr     r3, [r1, #0]                    @ block index
        ldr     r4, [r1, #4]                    @ start within block
        umull   r2, r3, r3, r2                  @ r3:r2 = index * size
        adds    r2, r2, r4
        adc     r3, r3, #0                      @ r3:r2 += start
        ldr     r0, [r0, #8]                    @ fd
        movs    r1, #0
        str     r1, [sp, #0]                    @ whence = SEEK_SET
        add     r1, sp, #8
        str     r1, [sp, #4]
        bl      FUN_901ad234                    @ non-zero = ok
        cmp     r0, #0
        it      ne
        movne   r0, #1
        add     sp, #16
        pop     {r4, pc}

@ cache_obj(h r0) -> r0 = cache object for fd h, or 0
@ Same lock / lookup / unlock as FUN_900f918a.
        .p2align 2
        .thumb_func
cache_obj:
        push    {r3, r4, r5, lr}                @ [sp] = lookup result slot
        mov     r5, r0
        MOV32   r4, CACHE_CTX
        ldr     r0, [r4, #0]                    @ lock handle
        cbz     r0, 1f
        ldr     r1, [r4, #4]                    @ cache initialised?
        cbz     r1, 1f
        mov     r1, #-1
        bl      FUN_90126448                    @ lock, wait forever
        cbz     r0, 1f
        mov     r1, r5
        mov     r0, sp
        bl      FUN_900f8fb8                    @ -> [sp]; 1 = found
        mov     r5, r0
        ldr     r0, [r4, #0]
        bl      FUN_90126458                    @ unlock
        cmp     r5, #1
        bne     1f
        ldr     r0, [sp]
        pop     {r3, r4, r5, pc}
1:      movs    r0, #0
        pop     {r3, r4, r5, pc}

@ cache_tell64(h r0) -> r1:r0 = 64-bit file position of the write cache, 0 if h is unknown
        .p2align 2
        .thumb_func
cache_tell64:
        push    {r4, lr}
        bl      cache_obj
        cbz     r0, 1f
        ldrd    r0, r1, [r0]                    @ obj+0 / obj+4 = position lo / hi
        pop     {r4, pc}
1:      movs    r1, #0
        pop     {r4, pc}

@ cache_seek64(h r0, off r3:r2) -> r0 = 0 ok, else an error code
@ FUN_900f918a with the high word kept: report a pending error once, else flush and set the position.
        .p2align 2
        .thumb_func
cache_seek64:
        push    {r4, r5, r6, lr}
        mov     r4, r2
        mov     r5, r3
        bl      cache_obj
        movs    r6, r0
        beq     2f
        ldrb    r0, [r6, #0x24]                 @ pending write error?
        cbz     r0, 1f
        movs    r1, #0
        strb    r1, [r6, #0x24]                 @ report it once, like the stock seek
        pop     {r4, r5, r6, pc}
1:      mov     r0, r6
        bl      FUN_900f92cc                    @ flush dirty blocks
        ldrb    r0, [r6, #0x24]                 @ error from that flush (0 = ok)
        strd    r4, r5, [r6]                    @ position = off
        pop     {r4, r5, r6, pc}
2:      movs    r0, #10
        pop     {r4, r5, r6, pc}

@ mdat_hdr: entered by b.w from 0x900fe7c0 with r0 = writer.
@ E = cache position = end of the mdat data (finalize has not seeked yet).
@ E < 4 GiB: stock code, byte-identical file. E >= 4 GiB: write the 32-byte large head
@   00000010 'ftyp' 'qt  ' 20070900 | 00000001 'mdat' be64(E - 0x10)
@ to file offset 0 and to writer+0x05..+0x24 (the struct's image of file bytes 0x00..0x1f).
@ Data stays at 0x20, so chunk offsets don't move. Returns like FUN_900fe7c0: 0 ok, 5 I/O error.
        .p2align 2
        .thumb_func
mdat_hdr:
replay_mdat:                                    @ the two instructions the b.w replaced
        push    {r4, r5, r6, lr}
        movs    r4, r0
        beq     9f                              @ writer NULL: stock returns 3 (Z still set)
        ldr     r0, [r4, #0]                    @ cache handle (fd)
        bl      cache_tell64                    @ r1:r0 = E
        cbnz    r1, 1f
        cmp     r4, #0                          @ Z = 0 again for the stock 'beq' at 0x900fe7c4
9:      b.w     resume_mdat
1:      sub     sp, #32
        subs    r5, r0, #0x10
        sbc     r6, r1, #0                      @ r6:r5 = E - 0x10 = mdat atom size
        movs    r0, #0x10
        STBE    r0, 0                           @ ftyp size 16 (no compatible brands)
        MOV32   r0, FOURCC_FTYP
        STBE    r0, 4
        MOV32   r0, FOURCC_QT
        STBE    r0, 8                           @ major brand, as stock
        MOV32   r0, FTYP_MINOR
        STBE    r0, 12                          @ minor version, as stock
        movs    r0, #1
        STBE    r0, 16                          @ mdat size 1 = 64-bit size follows
        MOV32   r0, FOURCC_MDAT
        STBE    r0, 20
        STBE    r6, 24                          @ largesize hi
        STBE    r5, 28                          @ largesize lo
        add     r0, r4, #5
        mov     r1, sp
        movs    r2, #32
        bl      FUN_9016f982                    @ writer+0x05 = new head (moov_seek reads it)
        ldr     r0, [r4, #0]
        movs    r1, #0
        movs    r2, #0
        bl      FUN_9012635c                    @ seek 0: the stock 32-bit seek is enough
        cmp     r0, #1
        bne     8f
        ldr     r0, [r4, #0]
        add     r1, r4, #5
        movs    r2, #32
        movs    r3, #0
        bl      FUN_90126332                    @ write 32 B
        cmp     r0, #1
        bne     8f
        movs    r0, #0
        b       7f
8:      movs    r0, #5
7:      add     sp, #32
        pop     {r4, r5, r6, pc}

@ moov_seek: replaces bl FUN_9012635c at 0x900fd3ea.
@ In: r0 = h, r1 = 0x18 + be32(writer+0x1d), r2 = 0; r4 = writer (callee-saved in FUN_900fd3d2).
@ If writer+0x15 holds {00000001 'mdat'} (only mdat_hdr writes that), seek to 0x10 + be64(writer+0x1d) = E.
@ Otherwise tail-call the stock seek unchanged. Returns 1 ok / 0 fail, like FUN_9012635c.
        .p2align 2
        .thumb_func
moov_seek:
        push    {r4, r5, r6, lr}
        mov     r5, r0
        mov     r6, r1
        add     r0, r4, #0x15
        bl      FUN_9016fa2c
        cmp     r0, #1
        bne     9f
        add     r0, r4, #0x19
        bl      FUN_9016fa2c
        MOV32   r1, FOURCC_MDAT
        cmp     r0, r1
        bne     9f
        add     r0, r4, #0x1d
        bl      FUN_9016fa2c                    @ largesize hi
        mov     r6, r0
        add     r0, r4, #0x21
        bl      FUN_9016fa2c                    @ largesize lo
        adds    r2, r0, #0x10
        adc     r3, r6, #0                      @ r3:r2 = 0x10 + largesize = E
        mov     r0, r5
        bl      cache_seek64                    @ 0 = ok
        clz     r0, r0
        lsrs    r0, r0, #5                      @ 0 -> 1, anything else -> 0
        pop     {r4, r5, r6, pc}
9:      mov     r0, r5
        mov     r1, r6
        movs    r2, #0
        pop     {r4, r5, r6, lr}
        b.w     FUN_9012635c

@ offs_hdr: replaces bl memcpy(hdr, sp, 12) at the stco header builds (video 0x900fe0d6, audio 0x900fdb5c).
@ hdr+0x0c = entry count n (be32), hdr+0x10 = pointer to n be32 chunk offsets (32-bit, they wrap).
@ Offsets only go up, with gaps far below 4 GiB, so a decrease means "crossed 4 GiB".
@ Then the header becomes co64: size 16 + 8n, fourcc 'co64'. Parent atom sizes are summed
@ from the stored child headers later, so they follow. Returns dst, like memcpy.
        .p2align 2
        .thumb_func
offs_hdr:
        push    {r4, r5, r6, lr}
        mov     r4, r0
        bl      FUN_9016f982                    @ the replaced memcpy
        add     r0, r4, #0xc
        bl      FUN_9016fa2c                    @ n
        subs    r5, r0, #1                      @ n - 1 comparisons
        ble     9f
        ldr     r6, [r4, #0x10]                 @ offset array
        LDBE    r1, r6                          @ prev = entry 0
1:      LDBE    r2, r6
        cmp     r2, r1
        blo     2f                              @ wrapped
        mov     r1, r2
        subs    r5, #1
        bne     1b
        b       9f
2:      add     r0, r4, #0xc
        bl      FUN_9016fa2c                    @ n
        lsls    r1, r0, #3
        adds    r1, #16
        mov     r0, r4
        bl      FUN_9016f9cc                    @ atom size = 16 + 8n
        add     r0, r4, #4
        MOV32   r1, FOURCC_CO64
        bl      FUN_9016f9cc                    @ fourcc = 'co64'
9:      mov     r0, r4
        pop     {r4, r5, r6, pc}

@ offs_emit(h r0, arr r1, len r2, hdr r3): replaces bl FUN_90126332(h, arr, len, 0) at 0x900fd6ba / 0x900fd948.
@ stco: tail-call the stock write unchanged.
@ co64 (len = 8n): rebuild 64-bit offsets, hi += (lo < previous lo), and write them in
@ batches of CO64_BATCH entries from a stack buffer (128 B: the CPU-copy path of the cache, never the
@ non-coherent DMA copy used above 0xff B). Returns 1 ok / 0 fail, like FUN_90126332.
        .p2align 2
        .thumb_func
offs_emit:
        push    {r4, r5, r6, r7, r8, r9, r10, r11, lr}
        sub     sp, #(CO64_BATCH * 8 + 4)       @ 36 + 132 = 168 B, 8-byte aligned
        mov     r4, r0                          @ h
        mov     r5, r1                          @ be32 array
        mov     r6, r2                          @ len
        add     r0, r3, #4
        bl      FUN_9016fa2c                    @ header fourcc
        MOV32   r1, FOURCC_CO64
        cmp     r0, r1
        bne     8f
        lsrs    r6, r6, #3                      @ entries left
        mov     r8, #0                          @ high word
        mov     r9, #0                          @ previous low word
1:      cmp     r6, #0
        beq     6f
        mov     r7, r6
        cmp     r7, #CO64_BATCH
        it      hi
        movhi   r7, #CO64_BATCH                 @ k = min(left, batch)
        subs    r6, r6, r7
        lsl     r10, r7, #3                     @ batch bytes
        mov     r11, sp
2:      LDBE    r2, r5                          @ low word
        cmp     r2, r9
        it      lo
        addlo   r8, r8, #1                      @ wrapped: next 4 GiB
        mov     r9, r2
        rev     r3, r8
        str     r3, [r11], #4                   @ be32 hi
        rev     r3, r2
        str     r3, [r11], #4                   @ be32 lo
        subs    r7, #1
        bne     2b
        mov     r0, r4
        mov     r1, sp
        mov     r2, r10
        movs    r3, #0
        bl      FUN_90126332
        cmp     r0, #1
        beq     1b
        movs    r0, #0
        b       7f
6:      movs    r0, #1
7:      add     sp, #(CO64_BATCH * 8 + 4)
        pop     {r4, r5, r6, r7, r8, r9, r10, r11, pc}
8:      mov     r0, r4
        mov     r1, r5
        mov     r2, r6
        movs    r3, #0
        add     sp, #(CO64_BATCH * 8 + 4)
        pop     {r4, r5, r6, r7, r8, r9, r10, r11, lr}
        b.w     FUN_90126332

@ movie_free_guard(info r0, slot r1) -> r1:r0 = free bytes for the clip limit.
@ Replaces bl FUN_901b4024(info, 0) at 0x90111c1c. Result = stock value, capped at CAP unless
@ the volume named like the slot's drive ("A:" / "B:") is mounted (+0x38 == 1) and exFAT (+0x3d == 4).
@ Unknown slot, unknown name, unmounted, or any other FS type -> cap. Reads the volume table
@ without the FS lock: the fields only change at mount/unmount, and a stale read errs toward the cap.
        .p2align 2
        .thumb_func
movie_free_guard:
        push    {r3, r4, r5, r6, r7, lr}
        mov     r4, r1
        movs    r1, #0                          @ the stock second argument
        bl      FUN_901b4024
        mov     r5, r0
        mov     r6, r1
        cmp     r4, #2
        bhs     5f
        mov     r0, r4
        bl      FUN_90129e30                    @ drive name
        mov     r4, r0
        MOV32   r1, VOLTAB
        movs    r2, #2                          @ volumes to check
1:      add     r3, r1, #0xc                    @ volume name
        mov     r0, r4
2:      ldrb    r12, [r0], #1
        ldrb    r7, [r3], #1
        cmp     r12, r7
        bne     3f
        cmp     r12, #0
        bne     2b
        ldrb    r0, [r1, #0x38]                 @ names match
        cmp     r0, #1
        bne     5f                              @ not mounted -> cap
        ldrb    r0, [r1, #0x3d]
        cmp     r0, #4
        beq     6f                              @ exFAT -> no cap
        b       5f
3:      adds    r1, #0x88
        subs    r2, #1
        bne     1b
5:      cmp     r6, #0                          @ min(r, CAP)
        bne     4f
        cmp     r5, #CAP
        bls     6f
4:      mov     r5, #CAP
        movs    r6, #0
6:      mov     r0, r5
        mov     r1, r6
        pop     {r3, r4, r5, r6, r7, pc}

@ big_limit: replaces 'mvn r1,#0x4000000' at 0x90254010 in FUN_90253fc8, reached only when the
@ destination's free bytes r7:r5 (lo:hi) exceed STOCK_CAP. Out: r1 = writer size limit
@ (stored to config[7] -> writer+0x398 by the next stock instruction). Leaf; keeps every other register.
@ The cap is lifted only if the movie path starts with a drive name ("A:"/"B:") whose volume is
@ mounted (+0x38 == 1) and exFAT (+0x3d == 4), and >= 4 GiB is free. Anything else: stock cap.
@ Tagged limit = BIG_TAG | (free >> 22) (4 MiB units, rounded down; < 2^26 units).
        .p2align 2
        .thumb_func
big_limit:
        push    {r0, r2, r3, r4, r6, lr}
        mvn     r1, #0x4000000                  @ STOCK_CAP unless proven exFAT below
        cbz     r5, 9f                          @ less than 4 GiB free: stock
        MOV32   r4, MOVIE_PATH
        ldrb    r2, [r4, #1]
        cmp     r2, #':'
        bne     9f
        ldrb    r6, [r4, #0]                    @ drive letter
        MOV32   r0, VOLTAB
        movs    r3, #2                          @ volumes to check
1:      ldrb    r2, [r0, #0xc]                  @ volume name must be exactly "<letter>:"
        cmp     r2, r6
        bne     2f
        ldrb    r2, [r0, #0xd]
        cmp     r2, #':'
        bne     2f
        ldrb    r2, [r0, #0xe]
        cbnz    r2, 2f
        ldrb    r2, [r0, #0x38]
        cmp     r2, #1
        bne     9f                              @ not mounted: stock
        ldrb    r2, [r0, #0x3d]
        cmp     r2, #4
        bne     9f                              @ not exFAT: stock
        lsrs    r1, r7, #22
        orr     r1, r1, r5, lsl #10             @ free >> 22 (exact while free < 2^54)
        cmp     r5, #0x10000
        itt     hs                              @ free >= 2^48 (impossible on SD): clamp
        movwhs  r1, #0xfffe
        movths  r1, #0x3ff
        orr     r1, r1, #BIG_TAG
        b       9f
2:      adds    r0, #0x88
        subs    r3, #1
        bne     1b
9:      pop     {r0, r2, r3, r4, r6, pc}

@ size_check: entered by b.w from 0x9016faa2 (FUN_9016faa2 entry) with r0 = writer, r1 = bytes to add.
@ Returns like the stock check: 3 = no writer, 1 = full, 0 = fits.
@ Untagged limits (FAT32, < 4 GiB free, in-camera edit) go back into the stock code unchanged.
@ Tagged: est = 64-bit cache position (file end) + (writer+0x3a0 - writer+0x39c) (the writer's own u32
@ estimate of headers + index; both counters grow by the same data, so the u32 difference is exact),
@ full if est + n > (limit & 0x03FFFFFF) << 22. A failed cache lookup counts as full.
        .p2align 2
        .thumb_func
size_check:
        cbz     r0, 3f
        ldr.w   r2, [r0, #0x398]                @ the replaced load
        cmp     r2, #BIG_TAG
        blo     8f                              @ < 0xFC000000: untagged
        adds    r3, r2, #1
        beq     8f                              @ 0xFFFFFFFF (edit path, >= 4 GiB free): untagged
        push    {r4, r5, r6, lr}
        mov     r4, r0
        mov     r5, r1
        bic     r6, r2, #BIG_TAG                @ limit in 4 MiB units
        ldr     r0, [r4, #0]                    @ fd
        bl      cache_obj
        cbz     r0, 7f
        ldrd    r2, r3, [r0]                    @ r3:r2 = file position = end of written data
        ldr.w   r0, [r4, #0x3a0]
        ldr.w   r1, [r4, #0x39c]
        subs    r0, r0, r1                      @ headers + index estimate
        adds    r2, r2, r0
        adc     r3, r3, #0
        adds    r2, r2, r5
        adc     r3, r3, #0                      @ r3:r2 = estimated final size after this write
        lsls    r0, r6, #22
        lsrs    r1, r6, #10                     @ r1:r0 = limit in bytes
        subs    r0, r0, r2
        sbcs    r1, r1, r3
        blo     7f                              @ limit < estimate: full
        movs    r0, #0
        pop     {r4, r5, r6, pc}
7:      movs    r0, #1
        pop     {r4, r5, r6, pc}
8:      b.w     resume_sizechk                  @ stock code: r0 = writer, r1 = n, r2 = limit
3:      movs    r0, #3
        bx      lr

cave_code_end:
        .org    CAVE_HI - B_VA                  @ assembler error here if the code outgrows the cave

@ ------------------------------------------------------------------ data sites above the cave

        @ Per-mode max clip length table (FUN_90111936, u32 ms, slot = size*10 + rate*2 + quality, q 0 = High).
        @ Every slot: just under the new index limits for its frame rate (CLIPMS refuses more).
        DSITE cliplen, 0x902fdd98, 120    @ orig c0270900804f1200c0270900804f1200804f120058731b00804f120058731b00804f120058731b00804f120058731b00804f120058731b0058731b0058731b0058731b0058731b0058731b0058731b0058731b0058731b0058731b0058731b0058731b0058731b0058731b0058731b0058731b0058731b00 | clip-length table, all 30 slots: High and Normal quality just under the 822 000-frame / 32 533 s index limits, capped at 9:00:00 (59.94p 3:48:30, 50p 4:33:50, 29.97p 7:37:00, 25p and 23.976p 9:00:00)
        CLIPMS  13710000, 60000, 1001    @ slot  0: 1920x1080 59.94p (1.3x crop) High: 10:00 -> 3:48:30
        CLIPMS  13710000, 60000, 1001    @ slot  1: 1920x1080 59.94p (1.3x crop) Normal: 20:00 -> 3:48:30
        CLIPMS  16430000, 50, 1          @ slot  2: 1920x1080 50p (1.3x crop) High: 10:00 -> 4:33:50
        CLIPMS  16430000, 50, 1          @ slot  3: 1920x1080 50p (1.3x crop) Normal: 20:00 -> 4:33:50
        CLIPMS  27420000, 30000, 1001    @ slot  4: 1920x1080 29.97p High: 20:00 -> 7:37:00
        CLIPMS  27420000, 30000, 1001    @ slot  5: 1920x1080 29.97p Normal: 29:59 -> 7:37:00
        CLIPMS  32400000, 25, 1          @ slot  6: 1920x1080 25p High: 20:00 -> 9:00:00
        CLIPMS  32400000, 25, 1          @ slot  7: 1920x1080 25p Normal: 29:59 -> 9:00:00
        CLIPMS  32400000, 24000, 1001    @ slot  8: 1920x1080 23.976p High: 20:00 -> 9:00:00
        CLIPMS  32400000, 24000, 1001    @ slot  9: 1920x1080 23.976p Normal: 29:59 -> 9:00:00
        CLIPMS  13710000, 60000, 1001    @ slot 10: 1280x720 59.94p High: 20:00 -> 3:48:30
        CLIPMS  13710000, 60000, 1001    @ slot 11: 1280x720 59.94p Normal: 29:59 -> 3:48:30
        CLIPMS  16430000, 50, 1          @ slot 12: 1280x720 50p High: 20:00 -> 4:33:50
        CLIPMS  16430000, 50, 1          @ slot 13: 1280x720 50p Normal: 29:59 -> 4:33:50
        CLIPMS  27420000, 30000, 1001    @ slot 14: 1280x720 29.97p High: 29:59 -> 7:37:00  (not a D7200 mode)
        CLIPMS  27420000, 30000, 1001    @ slot 15: 1280x720 29.97p Normal: 29:59 -> 7:37:00  (not a D7200 mode)
        CLIPMS  32400000, 25, 1          @ slot 16: 1280x720 25p High: 29:59 -> 9:00:00  (not a D7200 mode)
        CLIPMS  32400000, 25, 1          @ slot 17: 1280x720 25p Normal: 29:59 -> 9:00:00  (not a D7200 mode)
        CLIPMS  32400000, 24000, 1001    @ slot 18: 1280x720 23.976p High: 29:59 -> 9:00:00  (not a D7200 mode)
        CLIPMS  32400000, 24000, 1001    @ slot 19: 1280x720 23.976p Normal: 29:59 -> 9:00:00  (not a D7200 mode)
        CLIPMS  13710000, 60000, 1001    @ slot 20: 640x424 59.94p High: 29:59 -> 3:48:30  (not a D7200 mode)
        CLIPMS  13710000, 60000, 1001    @ slot 21: 640x424 59.94p Normal: 29:59 -> 3:48:30  (not a D7200 mode)
        CLIPMS  16430000, 50, 1          @ slot 22: 640x424 50p High: 29:59 -> 4:33:50  (not a D7200 mode)
        CLIPMS  16430000, 50, 1          @ slot 23: 640x424 50p Normal: 29:59 -> 4:33:50  (not a D7200 mode)
        CLIPMS  27420000, 30000, 1001    @ slot 24: 640x424 29.97p High: 29:59 -> 7:37:00
        CLIPMS  27420000, 30000, 1001    @ slot 25: 640x424 29.97p Normal: 29:59 -> 7:37:00
        CLIPMS  32400000, 25, 1          @ slot 26: 640x424 25p High: 29:59 -> 9:00:00
        CLIPMS  32400000, 25, 1          @ slot 27: 640x424 25p Normal: 29:59 -> 9:00:00
        CLIPMS  32400000, 24000, 1001    @ slot 28: 640x424 23.976p High: 29:59 -> 9:00:00  (not a D7200 mode)
        CLIPMS  32400000, 24000, 1001    @ slot 29: 640x424 23.976p Normal: 29:59 -> 9:00:00  (not a D7200 mode)
        ENDSITE cliplen

        @ Default buffer sizes (table 0x90caaa7c, read only by 0x902530d2): FUN_90112c28 allocates the record writer
        @ (index 2) and FUN_9016e02c the edit/trim writer (index 10) with these sizes from memory class 0x12, and
        @ FUN_900fe97a memsets WR_SIZE bytes of either one, so both must be >= WR_SIZE.
        DSITE bufrec, 0x90caaa84, 4     @ orig 00004000 | default size of buffer 2 (record writer struct): 4 MiB -> 0xf2b800
        .word   WR_SIZE
        ENDSITE bufrec
        DSITE bufedit, 0x90caaaa4, 4    @ orig 00004000 | default size of buffer 10 (edit/trim writer struct): 4 MiB -> 0xf2b800
        .word   WR_SIZE
        ENDSITE bufedit
