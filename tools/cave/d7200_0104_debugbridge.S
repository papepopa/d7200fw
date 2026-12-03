@ d7200_0104_debugbridge.S: a read-only RAM peek as PTP vendor operation 0x90D0, Nikon D7200 C 1.04 B firmware.
@ spec-name: debugbridge: read-only RAM peek over USB-PTP as vendor op 0x90D0 (D7200 1.04 cave)
@ spec-notes: Adds one vendor PTP operation, opcode 0x90D0, that returns up to 0x7FFF4 bytes of RAM over the USB-B port. The host sends op 0x90D0 with two 32-bit parameters (address, length); the camera copies [address, address+length) into the PTP data phase and replies Response_OK (0x2001). address must lie in real RAM 0x10000000..0x27FFFFFF (RealMemEnd); out-of-range or zero length is refused with Invalid_Parameter (0x201D) and no data phase; length is clamped to the region end and to the 0x7FFF4-byte shared buffer. The handler hooks only the executor's OperationNotSupported fall-through (FUN_90105740 @ 0x901057f8, reached when the opcode is unknown), so every stock opcode is unaffected and every other unknown opcode still gets the stock 0x2005. Read-only: it never writes camera memory. Risk: a read that faults freezes the PTP task until a battery pull (nothing is flashed). The opcode is reachable by any PTP peer on the active session, so if built-in Wi-Fi is enabled and paired a Wi-Fi client could also issue it (the body cannot distinguish tether from PTP-IP at this layer). libgphoto2 never emits 0x90D0. Design: notes/handover-usb-debug.md and the USB debug view feasibility section of notes/findings.md. NOT FLASHED, NOT CAMERA-TESTED.
@
@ Layout and conventions follow tools/cave/d7200_0104_co64.S:
@   one .text section standing for the B block (section offset == B offset, VA = B_VA + offset);
@   every branch target is a label llvm-mc resolves itself (no relocations); firmware functions are
@   symbols at fixed offsets (FW macro, each with a stock bl/b.w witness); the patch site comes first
@   (in address order), then the cave code. mkspec.py reads the SITE line and the cave bounds.
@ ABI: AAPCS. r0-r3,r12 scratch; r4-r11 preserved across the stock helpers called here.

        .syntax unified
        .thumb
        .text

        .set    B_VA,      0x90020000           @ B block load address
        .set    CAVE_LO,   0x90275000           @ code cave: zero padding before the L1 page table (0x90278000)
        .set    CAVE_HI,   0x90278000

        .set    OP_PEEK,   0x90d0               @ the new vendor operation code
        .set    RAM_LO,    0x10000000           @ lowest readable address (stock memdump guard)
        .set    RAM_HI,    0x28000000           @ one past RealMemEnd (SYSCONF RealMemEnd = 0x27ffffff)
        .set    CAP,       0x7fff4              @ max payload = shared buffer 0x80000 - 0xc header

        .set    RESP_OK,     0x2001             @ PTP Response OK
        .set    RESP_NOTSUP, 0x2005             @ Operation_Not_Supported (stock reply, replayed)
        .set    RESP_DFAIL,  0x2007             @ Incomplete_Transfer (data send failed), as model handler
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

@ ------------------------------------------------------------------ firmware functions (all Thumb)

        FW FUN_9016f982, 0x9016f982, 0x900fe0d6 @ memcpy (dst, src, n) -> dst
        FW FUN_901ac3ba, 0x901ac3ba, 0x9021b008 @ shared PTP data buffer payload ptr (buffer + 0xc)
        FW FUN_901ac560, 0x901ac560, 0x9021b048 @ send data phase (container, bufptr, len, -1) -> !0 ok
        FW FUN_901ac4d2, 0x901ac4d2, 0x901057e2 @ build/send PTP response (container, code, nparam, params, mode)

@ ------------------------------------------------------------------ patch site

        @ FUN_90105740 (vendor-op executor): the OperationNotSupported fall-through at 0x901057f8, reached
        @ only by the 'beq' at 0x90105760 when the opcode lookup (FUN_9010564c) returns 0 (unknown op).
        @ At entry here r4 = opcode, r6 = command container, r5 = 0; [sp,#0] is the executor's scratch slot.
        @ Replace the whole 12-byte NotSupported block with a jump to the cave (the stock reply is replayed
        @ there for every opcode that is not 0x90D0). The trailing nops are never executed.
        SITE peek, 0x901057f8, 12, 0x90105740, 0x90105804       @ orig 002342f205011a460095ede7 | vendor-op executor NotSupported path: intercept opcode 0x90D0 (read-only RAM peek), else stock 0x2005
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
@ Not 0x90D0  -> replay the stock Operation_Not_Supported reply and return 0.
@ 0x90D0      -> read (addr,len) from the container, range-check and clamp, copy addr..addr+len into the
@                shared PTP buffer, send it as the data phase, reply OK, and return 0 (NOT 1).
@ Returns by running FUN_90105740's own epilogue pop, so the stack frame is restored correctly.
@
@ IMPORTANT (return value): every path here returns 0, exactly like the stock OperationNotSupported path.
@   The command loop (0x900a896a) does `if (FUN_90105740() != 0) FUN_90105804(container)`. FUN_90105804
@   re-looks-up the opcode (FUN_9010564c) and calls descriptor->[0x14]() -- the per-op completion. 0x90D0
@   is unregistered, so the lookup returns NULL and the call derefs NULL+0x14: a data abort that faults the
@   PTP task (camera wedges, won't power off, needs a battery pull). Returning 0 makes the loop SKIP that
@   crashing cleanup, just as it does for every unknown opcode. The data phase + response are already sent
@   below, so skipping FUN_90105804 only skips a cleanup that does not exist for us.
@   (First camera bug fix 2026-12-03: handler used to return 1 and wedged after exactly one read.)
        .p2align 2
        .thumb_func
peek_entry:
        movw    r0, #OP_PEEK
        cmp     r4, r0
        bne     peek_notsup

        ldr     r5, [r6, #0x0c]                 @ r5 = addr   (param 1; callee-saved across the helpers)
        ldr     r7, [r6, #0x10]                 @ r7 = len    (param 2)

        MOV32   r0, RAM_LO
        cmp     r5, r0
        blo     peek_badparam                   @ addr < 0x10000000
        MOV32   r1, RAM_HI
        cmp     r5, r1
        bhs     peek_badparam                   @ addr >= 0x28000000

        subs    r0, r1, r5                      @ bytes available to the region end
        cmp     r7, r0
        it      hi
        movhi   r7, r0                          @ len = min(len, RAM_HI - addr)
        MOV32   r0, CAP
        cmp     r7, r0
        it      hi
        movhi   r7, r0                          @ len = min(len, CAP)
        cmp     r7, #0
        beq     peek_badparam                   @ nothing to read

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
        movs    r0, #0                          @ return 0: skip the loop's FUN_90105804 (NULL-deref on 0x90D0)
        b       peek_return

peek_badparam:
        movw    r1, #RESP_INVAL
        movs    r2, #0
        str     r2, [sp, #0]                    @ mode 0: response, no data phase
        movs    r3, #0
        mov     r0, r6
        bl      FUN_901ac4d2
        movs    r0, #0                          @ return 0: skip the loop's FUN_90105804 (NULL-deref on 0x90D0)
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
