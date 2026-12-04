@ d7200_0104_debugbridge_v3.S: read-only debug bridge, PTP vendor ops 0x90D0/0x90D1/0x90D2. Nikon D7200 C 1.04 B.
@ spec-name: debugbridge-v3: read-only RAM peek (0x90D0) + HW-register read (0x90D1) + cache-invalidated RAM peek (0x90D2) (D7200 1.04 cave)
@ spec-notes: Superset of debugbridge v2. Adds two opt-in vendor operations next to the proven 0x90D0 RAM peek:
@   0x90D1 peekio  - read a HW-register window [0x08000000,0x08010000) (the display/compositor block incl. 0x08004000);
@                    len capped to 0x1000 and rounded down to a word; a word-aligned ldr/str loop copies it into the PTP
@                    data phase. Lets the host read the compositor's active DMA-base register (reg<<6 = the live frame
@                    buffer address). RISK: device reads can have side effects (clear-on-read/FIFO); window is narrow.
@   0x90D2 peekc   - same as 0x90D0 (RAM 0x10000000..0x27FFFFFF, clamped to region end and the 0x7FFF4 buffer) but first
@                    invalidates the D-cache over [addr&~0x1f, addr+len) (inline DCIMVAC, 32B lines, dsb/isb), so a
@                    write-back-cached DMA buffer reads coherently in-camera. EXPERIMENTAL: inline mcr is untested in a
@                    cave. Invalidate-only (never clean) is safe for ISP buffers the CPU never writes.
@   0x90D0 peek    - unchanged from v2 (byte-for-byte handler logic). Every stock opcode and every other unknown opcode
@                    is unaffected (the hook is still only the executor's OperationNotSupported fall-through).
@ All ops are read-only: they never write camera memory, only the PTP shared buffer and the executor's [sp] scratch slot.
@ They are stateless: no hook, no persistent scratch, no self-modifying cave. Risk unchanged from v2 except as noted per op
@ (a faulting read freezes the PTP task until a battery pull; nothing is flashed by a read). The opcodes are reachable by
@ any PTP peer on the active session (USB or, if enabled+paired, Wi-Fi/PTP-IP). libgphoto2 never emits 0x90Dx.
@ Design: notes/findings.md '2026-12-04 (cont.)'. NOT FLASHED, NOT CAMERA-TESTED.
@
@ Layout/conventions follow tools/cave/d7200_0104_debugbridge.S (v2): one .text section for the B block (section offset ==
@ B offset, VA = B_VA + offset); every branch target is a label llvm-mc resolves itself; firmware functions are symbols at
@ fixed offsets (FW macro, each with a stock bl/b.w witness); the patch site comes first, then the cave code.
@ ABI: AAPCS. r0-r3,r12 scratch; r4-r11 preserved across the stock helpers called here.

        .syntax unified
        .thumb
        .text

        .set    B_VA,      0x90020000           @ B block load address
        .set    CAVE_LO,   0x90275000           @ code cave: zero padding before the L1 page table (0x90278000)
        .set    CAVE_HI,   0x90278000

        .set    OP_PEEK,   0x90d0               @ RAM peek (v2, unchanged)
        .set    OP_PEEKIO, 0x90d1               @ HW-register read
        .set    OP_PEEKC,  0x90d2               @ cache-invalidated RAM peek
        .set    RAM_LO,    0x10000000           @ lowest readable RAM address (stock memdump guard)
        .set    RAM_HI,    0x28000000           @ one past RealMemEnd (SYSCONF RealMemEnd = 0x27ffffff)
        .set    IO_LO,     0x08000000           @ HW-register window lo (display/compositor block)
        .set    IO_HI,     0x08010000           @ HW-register window hi (64 KiB; 0x08004000 is the compositor)
        .set    IO_CAP,    0x1000               @ max bytes per peekio call (keep register reads small)
        .set    CAP,       0x7fff4              @ max payload = shared buffer 0x80000 - 0xc header
        .set    LINE,      0x20                 @ D-cache line = 32 B (ROM clean loop @0x900201ac steps 8 words)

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
        subs    r0, r1, r5                      @ bytes to region end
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

@ ------------------------------------------------------------------ patch site

        @ FUN_90105740 (vendor-op executor): the OperationNotSupported fall-through at 0x901057f8, reached only by the
        @ 'beq' at 0x90105760 when the opcode lookup (FUN_9010564c) returns 0 (unknown op). Replace the 12-byte
        @ NotSupported block with a jump to the cave; the stock reply is replayed there for every opcode that is not
        @ one of ours. At entry r4 = opcode, r6 = command container, r5 = 0; [sp,#0] is the executor's scratch slot.
        SITE peek, 0x901057f8, 12, 0x90105740, 0x90105804       @ orig 002342f205011a460095ede7 | vendor-op executor NotSupported path: intercept 0x90D0/0x90D1/0x90D2, else stock 0x2005
        b.w     peek_entry
        nop
        nop
        nop
        nop
        ENDSITE peek

@ ------------------------------------------------------------------ cave code

        .org    CAVE_LO - B_VA
cave_start:

@ peek_entry: entered by b.w from 0x901057f8. r4 = opcode, r6 = container, r5 = 0.
@ Dispatch on r4; unknown -> replay stock Operation_Not_Supported. Every path returns 0 (NOT 1), exactly like the stock
@ OperationNotSupported path, so the command loop (0x900a896a) SKIPS FUN_90105804 (which would NULL-deref on an
@ unregistered opcode). See v2 for the full return-value rationale.
        .p2align 2
        .thumb_func
peek_entry:
        movw    r0, #OP_PEEK
        cmp     r4, r0
        beq     op_peek
        movw    r0, #OP_PEEKIO
        cmp     r4, r0
        beq     op_peekio
        movw    r0, #OP_PEEKC
        cmp     r4, r0
        beq     op_peekc
        b       peek_notsup

@ --- 0x90D0 peek: RAM read (v2 behaviour) -----------------------------------
op_peek:
        ldr     r5, [r6, #0x0c]                 @ r5 = addr (param 1; callee-saved across the helpers)
        ldr     r7, [r6, #0x10]                 @ r7 = len  (param 2)
        RAMCHECK
        b       peek_copy_send

@ --- 0x90D2 peekc: RAM read with a D-cache invalidate first -----------------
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

@ shared RAM copy + send: r5 = addr, r7 = len, r6 = container
peek_copy_send:
        bl      FUN_901ac3ba                    @ r0 = shared payload ptr (buffer + 0xc)
        mov     r4, r0                          @ r4 = dest (callee-saved)
        mov     r0, r4
        mov     r1, r5
        mov     r2, r7
        bl      FUN_9016f982                    @ memcpy(dest, addr, len)
        b       peek_send

@ --- 0x90D1 peekio: HW-register window read ---------------------------------
op_peekio:
        ldr     r5, [r6, #0x0c]                 @ r5 = addr
        ldr     r7, [r6, #0x10]                 @ r7 = len
        MOV32   r0, IO_LO
        cmp     r5, r0
        blo     peek_badparam
        MOV32   r1, IO_HI
        cmp     r5, r1
        bhs     peek_badparam
        subs    r0, r1, r5                      @ bytes to window end
        cmp     r7, r0
        it      hi
        movhi   r7, r0
        MOV32   r0, IO_CAP
        cmp     r7, r0
        it      hi
        movhi   r7, r0                          @ len = min(len, IO_CAP)
        bic     r7, r7, #3                      @ whole words only
        cmp     r7, #0
        beq     peek_badparam
        bl      FUN_901ac3ba                    @ r0 = shared payload ptr
        mov     r4, r0                          @ r4 = dest
        movs    r3, #0                          @ byte index
peekio_lp:
        ldr     r0, [r5, r3]                    @ volatile 32-bit register read
        str     r0, [r4, r3]
        adds    r3, r3, #4
        cmp     r3, r7
        blo     peekio_lp
        @ fall through to peek_send

@ shared send + response: r6 = container, r4 = bufptr, r7 = len
peek_send:
        mov     r0, r6
        mov     r1, r4
        mov     r2, r7
        mvn     r3, #0                          @ -1
        bl      FUN_901ac560                    @ send data phase; r0 = !0 ok / 0 fail
        cmp     r0, #0
        beq     peek_sendfail
        movw    r1, #RESP_OK
        movs    r2, #0
        str     r2, [sp, #0]                    @ mode 0: normal response container
        b       peek_respond
peek_sendfail:
        movw    r1, #RESP_DFAIL
        movs    r2, #1
        str     r2, [sp, #0]                    @ mode 1: data send failed
peek_respond:
        movs    r2, #0                          @ nparam = 0
        movs    r3, #0                          @ params = 0
        mov     r0, r6
        bl      FUN_901ac4d2
        movs    r0, #0                          @ return 0: skip the loop's FUN_90105804 (NULL-deref on our opcodes)
        b       peek_return

peek_badparam:
        movw    r1, #RESP_INVAL
        movs    r2, #0
        str     r2, [sp, #0]                    @ mode 0: response, no data phase
        movs    r3, #0
        mov     r0, r6
        bl      FUN_901ac4d2
        movs    r0, #0
        b       peek_return

peek_notsup:
        movw    r1, #RESP_NOTSUP                @ stock Operation_Not_Supported
        movs    r2, #0
        str     r2, [sp, #0]                    @ mode 0, as stock (r5 was 0)
        movs    r3, #0
        mov     r0, r6
        bl      FUN_901ac4d2
        movs    r0, #0                          @ stock NotSupported path returns 0

peek_return:
        pop.w   {r2, r3, r4, r5, r6, r7, r8, r9, r10, r11, r12, pc}

cave_code_end:
        .org    CAVE_HI - B_VA                  @ assembler error here if the cave code overflows
