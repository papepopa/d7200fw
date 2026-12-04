@ d7200_0104_debugbridge_v4.S: read-only debug bridge + live-frame commit hook. Nikon D7200 C 1.04 B.
@ spec-name: debugbridge-v4: RAM peek (0x90D0) + cache-invalidated peek (0x90D2) + LV-commit hook stashing the live layerobj (D7200 1.04 cave)
@ spec-notes: Superset of debugbridge v2's RAM peek, PLUS a per-frame hook that captures the live-view image
@   layer's handle so the host can find and read the live frame buffer (feature A', leg 1). Two patch sites:
@   (1) the vendor-op executor NotSupported fall-through (as v2/v3): adds read opcodes
@         0x90D0 peek  - RAM 0x10000000..0x27FFFFFF (unchanged from v2).
@         0x90D2 peekc - same, but invalidates the D-cache first (inline DCIMVAC) so a write-back-cached DMA
@                        buffer reads coherently. (peekio/0x90D1 from v3 is intentionally OMITTED - raw MMIO
@                        reads froze the PTP task; not safe without more static work.)
@   (2) the display-layer commit FUN_9011059c image path (mode in {0,1}) at 0x901105ea: a tiny hook that reads
@         the register-threaded layerobj (r6, set by the untouched 0x901105e8 ldr) and stashes
@         {magic, framecount, layerobj, buf=[layerobj+0x30], width=[+0x10].h, height=[+0x14].h, kind=*layerobj,
@          fmt=[+1].b} into the firmware debug log ring at STASH (0x10115a00), which is idle (logging off), then
@         cleans that cache line to DRAM (inline DCCMVAC) so the host 'peek' reads it fresh. The hook preserves
@         r0-r3 (r0 is live = layer index), leaves r6/ip as the stock code expects, and resumes at 0x901105f0.
@   Read-only w.r.t. camera function: the ONLY memory the patch writes is the 0x20-byte STASH inside the idle log
@   ring (never a stock structure, never the log control block 0x100a1bb0) and the PTP shared buffer. The hook
@   runs on the display task every image-layer commit; it is ~25 instructions + a 1-line cache clean.
@   Host use: peek STASH (0x20 B) -> buf/dims/framecount; then peekc buf (width*height*2) -> the live frame.
@   Risk: as v2 (a faulting read freezes the PTP task until a battery pull; the opcodes are reachable by any PTP
@   peer on the session). The hook dereferences layerobj exactly where the stock code already does, so it adds no
@   new fault surface on a valid frame. If firmware logging is somehow turned on, it and the stash could clobber
@   each other - keep logging off while using this build. Design: notes/findings.md '2026-12-04 (cont.)'.
@   NOT FLASHED, NOT CAMERA-TESTED.
@
@ Layout/conventions follow tools/cave/d7200_0104_co64.S and d7200_0104_debugbridge.S: one .text section for the
@ B block (section offset == B offset, VA = B_VA + offset); every branch target is a label llvm-mc resolves itself;
@ firmware functions are symbols at fixed offsets (FW macro, each with a stock bl/b.w witness); resume_<site> points
@ are the end of a code site; patch sites come first in address order, then the cave code.
@ ABI: AAPCS. r0-r3,r12 scratch; r4-r11 preserved across the stock helpers called here.

        .syntax unified
        .thumb
        .text

        .set    B_VA,      0x90020000           @ B block load address
        .set    CAVE_LO,   0x90275000           @ code cave: zero padding before the L1 page table (0x90278000)
        .set    CAVE_HI,   0x90278000

        .set    OP_PEEK,   0x90d0               @ RAM peek (v2, unchanged)
        .set    OP_PEEKC,  0x90d2               @ cache-invalidated RAM peek
        .set    RAM_LO,    0x10000000           @ lowest readable RAM address (stock memdump guard)
        .set    RAM_HI,    0x28000000           @ one past RealMemEnd (SYSCONF RealMemEnd = 0x27ffffff)
        .set    CAP,       0x7fff4              @ max payload = shared buffer 0x80000 - 0xc header
        .set    LINE,      0x20                 @ D-cache line = 32 B (ROM clean loop @0x900201ac steps 8 words)
        .set    STASH,     0x10115a00           @ live-frame stash: 0x20 B, 0x20-aligned, in the idle log ring
        .set    STASH_MAGIC, 0xf0ca5eed         @ sentinel so the host knows the hook has run

        .set    RESP_OK,     0x2001             @ PTP Response OK
        .set    RESP_NOTSUP, 0x2005             @ Operation_Not_Supported (stock reply, replayed)
        .set    RESP_DFAIL,  0x2007             @ Incomplete_Transfer (data send failed)
        .set    RESP_INVAL,  0x201d             @ Invalid_Parameter (bad address/length)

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

        .macro MOV32 rd, val
        movw    \rd, #((\val) & 0xffff)
        movt    \rd, #(((\val) >> 16) & 0xffff)
        .endm

        @ RAMCHECK: r5=addr, r7=len. Reject out-of-RAM/zero; clamp len to region end and CAP. Scratch r0,r1.
        .macro RAMCHECK
        MOV32   r0, RAM_LO
        cmp     r5, r0
        blo     peek_badparam
        MOV32   r1, RAM_HI
        cmp     r5, r1
        bhs     peek_badparam
        subs    r0, r1, r5
        cmp     r7, r0
        it      hi
        movhi   r7, r0
        MOV32   r0, CAP
        cmp     r7, r0
        it      hi
        movhi   r7, r0
        cmp     r7, #0
        beq     peek_badparam
        .endm

@ ------------------------------------------------------------------ firmware functions (all Thumb)

        FW FUN_9016f982, 0x9016f982, 0x900fe0d6 @ memcpy (dst, src, n) -> dst
        FW FUN_901ac3ba, 0x901ac3ba, 0x9021b008 @ shared PTP data buffer payload ptr (buffer + 0xc)
        FW FUN_901ac560, 0x901ac560, 0x9021b048 @ send data phase (container, bufptr, len, -1) -> !0 ok
        FW FUN_901ac4d2, 0x901ac4d2, 0x901057e2 @ build/send PTP response (container, code, nparam, params, mode)

@ ------------------------------------------------------------------ resume points (== end of a code site)

        .set    resume_hook, b_base + (0x901105f0 - B_VA)   @ FUN_9011059c, just after the stolen ldrb.w+b

@ ------------------------------------------------------------------ patch site 1: vendor-op executor

        @ FUN_90105740 NotSupported fall-through at 0x901057f8 (r4=opcode, r6=container, r5=0; [sp,#0]=scratch).
        SITE peek, 0x901057f8, 12, 0x90105740, 0x90105804       @ orig 002342f205011a460095ede7 | vendor-op executor NotSupported path: intercept 0x90D0/0x90D2, else stock 0x2005
        b.w     peek_entry
        nop
        nop
        nop
        nop
        ENDSITE peek

@ ------------------------------------------------------------------ patch site 2: LV-commit image path

        @ FUN_9011059c image path. 0x901105e8 'ldr r6,[r7,#0x2c]' (r6 = layerobj) is LEFT IN PLACE; we steal the
        @ next two insns at 0x901105ea ('ldrb.w ip,[r6]' + 'b 0x901105f2'), replicate them in the cave after the
        @ stash, and resume at site end 0x901105f0 (the overlay path's idempotent 'ldr r6,[r7,#0x2c]'). Only the
        @ mode in {0,1} image path reaches 0x901105e8/0x901105ea; overlay commits enter at 0x901105f0, untouched.
        SITE hook, 0x901105ea, 6, 0x9011059c, 0x90110642        @ orig 96f800c000e0 | LV image commit: stash the live layerobj for the host, then resume
        b.w     hook_entry
        nop
        ENDSITE hook

@ ------------------------------------------------------------------ cave code

        .org    CAVE_LO - B_VA
cave_start:

@ ---- vendor-op executor hook: entered by b.w from 0x901057f8. r4=opcode, r6=container, r5=0.
@ Dispatch on r4; unknown -> replay stock Operation_Not_Supported. Every path returns 0 (the v2 fix) so the
@ command loop skips FUN_90105804's NULL-deref on an unregistered opcode. See v2 README for the rationale.
        .p2align 2
        .thumb_func
peek_entry:
        movw    r0, #OP_PEEK
        cmp     r4, r0
        beq     op_peek
        movw    r0, #OP_PEEKC
        cmp     r4, r0
        beq     op_peekc
        b       peek_notsup

op_peek:
        ldr     r5, [r6, #0x0c]                 @ r5 = addr (param 1)
        ldr     r7, [r6, #0x10]                 @ r7 = len  (param 2)
        RAMCHECK
        b       peek_copy_send

op_peekc:
        ldr     r5, [r6, #0x0c]
        ldr     r7, [r6, #0x10]
        RAMCHECK
        dsb     sy
        bic     r0, r5, #(LINE - 1)             @ line-aligned start
        adds    r1, r5, r7                      @ end (exclusive)
peekc_inv:
        mcr     p15, 0, r0, c7, c6, 1           @ DCIMVAC: invalidate D-cache line by MVA to PoC
        adds    r0, r0, #LINE
        cmp     r0, r1
        blo     peekc_inv
        dsb     sy
        isb     sy
        b       peek_copy_send

peek_copy_send:                                 @ r5 = addr, r7 = len, r6 = container
        bl      FUN_901ac3ba                    @ r0 = shared payload ptr (buffer + 0xc)
        mov     r4, r0                          @ r4 = dest (callee-saved)
        mov     r0, r4
        mov     r1, r5
        mov     r2, r7
        bl      FUN_9016f982                    @ memcpy(dest, addr, len)
        mov     r0, r6                          @ container
        mov     r1, r4                          @ bufptr
        mov     r2, r7                          @ len
        mvn     r3, #0                          @ -1
        bl      FUN_901ac560                    @ send data phase; r0 = !0 ok / 0 fail
        cmp     r0, #0
        beq     peek_sendfail
        movw    r1, #RESP_OK
        movs    r2, #0
        str     r2, [sp, #0]
        b       peek_respond
peek_sendfail:
        movw    r1, #RESP_DFAIL
        movs    r2, #1
        str     r2, [sp, #0]
peek_respond:
        movs    r2, #0
        movs    r3, #0
        mov     r0, r6
        bl      FUN_901ac4d2
        movs    r0, #0
        b       peek_return
peek_badparam:
        movw    r1, #RESP_INVAL
        movs    r2, #0
        str     r2, [sp, #0]
        movs    r3, #0
        mov     r0, r6
        bl      FUN_901ac4d2
        movs    r0, #0
        b       peek_return
peek_notsup:
        movw    r1, #RESP_NOTSUP
        movs    r2, #0
        str     r2, [sp, #0]
        movs    r3, #0
        mov     r0, r6
        bl      FUN_901ac4d2
        movs    r0, #0
peek_return:
        pop.w   {r2, r3, r4, r5, r6, r7, r8, r9, r10, r11, r12, pc}

@ ---- LV-commit hook: entered by b.w from 0x901105ea. r6 = layerobj (set by the untouched 0x901105e8 ldr),
@ r7 = descriptor. Replicate the stolen 'ldrb.w ip,[r6]', stash the live frame handle, clean it to DRAM, resume.
        .p2align 2
        .thumb_func
hook_entry:
        ldrb.w  ip, [r6]                        @ (replicated) ip = kind = *layerobj
        push    {r0, r1, r2, r3}
        MOV32   r0, STASH                        @ r0 = stash base (0x20-aligned, in the idle log ring)
        MOV32   r1, STASH_MAGIC
        str     r1, [r0, #0x00]                  @ magic
        ldr     r1, [r0, #0x04]
        adds    r1, r1, #1
        str     r1, [r0, #0x04]                  @ ++framecount
        str     r6, [r0, #0x08]                  @ layerobj
        ldr     r1, [r6, #0x30]
        str     r1, [r0, #0x0c]                  @ buf = *(layerobj+0x30)
        ldrh    r1, [r6, #0x10]
        str     r1, [r0, #0x10]                  @ width  (u16)
        ldrh    r1, [r6, #0x14]
        str     r1, [r0, #0x14]                  @ height (u16)
        str     ip, [r0, #0x18]                  @ kind = *layerobj
        ldrb    r1, [r6, #0x01]
        str     r1, [r0, #0x1c]                  @ fmt = layerobj[1]
        dsb     sy
        mcr     p15, 0, r0, c7, c10, 1           @ DCCMVAC: clean the stash line to DRAM (r0 line-aligned)
        dsb     sy
        pop     {r0, r1, r2, r3}
        b.w     resume_hook                      @ 0x901105f0

cave_code_end:
        .org    CAVE_HI - B_VA                  @ assembler error here if the cave code overflows
