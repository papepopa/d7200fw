@ d7200_0104_hourfield.S: movie live-view remaining time shows hours ("8h40m") from 1 h up, Nikon D7200 C 1.04 B firmware.
@ spec-name: Movie remaining time with hours (8h40m)
@ spec-notes: The movie live-view remaining-time widget (FUN_9019e45c, overlay item 0x19) prints "%uh%02um" (e.g. 8h40m) while 1 h or more remains, and the stock "%02um%02us" (e.g. 59m59s) below 1 h, byte-identical to stock there. The stock snprintf call is replaced by a branch to a small cave formatter that writes the same 8-byte stack buffer; no new memory, no calls. NOT camera-tested.
@
@ Built by tools/cave/mkspec.py (same layout rules as d7200_0104_co64.S and d7200_0104_titles.S: one .text
@ section = the B block, branches resolved by llvm-mc, SITE lines checked against the firmware).
@ Cave use: 0x90277800..0x90278000. co64 uses 0x90275000..0x902753ea, titles 0x90277000..0x902772c0, so all
@ three can be combined (titles.S keeps CAVE_HI 0x90278000 as its own guard; its code ends at 0x902772c0).
@
@ Stock code (FUN_9019e45c, frame push.w {r1-r11, lr}, buffer sp+4..sp+0xb = 8 B):
@   0x9019e4ac  ldrh.w r9, [0x102b97f4 + 0xaa]       remaining seconds (u16; skipped when [+0xb8] != 0)
@   0x9019e4b4  blx 0x9015e4d8 (r9 / 60)             r0 = minutes, r1 = seconds (remainder)
@   0x9019e4bc  mov r3, r0                            r3 = minutes; r1 stays the seconds up to 0x9019e5ba
@   0x9019e5ba  str r1,[sp]; movs r1,#7; adr r2,"%02um%02us"; add r0,sp,#4; blx snprintf   <- this site
@   0x9019e5c6  movs r0,#0; add r3,sp,#4; strb r0,[sp,#0xa]; str r5,[sp]; b 0x9019e4d6
@   0x9019e4d6  FUN_9019ced6(0x34, 0x19, 7, buf, style)   draws the text
@ The stock snprintf has size 7, and buf[6] = 0 afterwards, so 100+ minutes print as "520m05" (6 chars).
@ The cave writes at most 6 chars + NUL into sp+4 (the same buffer), then resumes at 0x9019e5c6, which
@ still sets buf[6] = 0 and draws. Hours: u16 seconds <= 65535 -> minutes <= 1092 -> hours <= 18, so the
@ longest text is "18h12m" (6 chars); the xl clip cap (9:00:00) gives at most "9h00m".

        .syntax unified
        .thumb
        .text

        .set    B_VA,     0x90020000
        .set    CAVE_LO,  0x90277800
        .set    CAVE_HI,  0x90278000

b_base:

        .macro SITE name, va, len, fn_start, fn_end
        .org    \va - B_VA
site_\name:
        .set    sitelen_\name, \len
        .set    sitefn_\name, \fn_start
        .set    sitefnend_\name, \fn_end
        .endm

        .macro ENDSITE name
site_\name\()_end:
        .if (site_\name\()_end - site_\name) != sitelen_\name
        .error "site \name: length does not match"
        .endif
        .endm

        @ resume_<site> = end of that site; mkspec.py allows b.w there and checks the address
        .set    resume_lvtime, b_base + (0x9019e5c6 - B_VA)    @ FUN_9019e45c after the snprintf call

@ ------------------------------------------------------------------ patch site

        SITE lvtime, 0x9019e5ba, 12, 0x9019e45c, 0x9019e5d2   @ orig 00910721b2a201a8bff7caee | LV remaining time: str r1,[sp]; movs r1,#7; adr r2,fmt; add r0,sp,#4; blx snprintf -> b.w lvtime_hook
        b.w     lvtime_hook
        nop                                     @ never executed (the hook resumes after the site)
        nop
        nop
        nop
        ENDSITE lvtime

@ ------------------------------------------------------------------ cave

        .org    CAVE_LO - B_VA
cave_start:

@ lvtime_hook: entered by b.w from 0x9019e5ba, inside FUN_9019e45c's frame (lr is saved there).
@ In: r3 = minutes, r1 = seconds (0..59). Writes the text + NUL to sp+4. Uses r0-r3, r12, lr only
@ (the stock snprintf call it replaces clobbers the same caller-saved set).
        .p2align 2
        .thumb_func
lvtime_hook:
        add     r0, sp, #4                      @ r0 = write pointer into the stock buffer
        cmp     r3, #60
        bhs     1f
        @ below 1 h: "MMmSSs", same text as the stock "%02um%02us"
        mov     r2, r3
        bl      put2
        movs    r2, #'m'
        strb    r2, [r0], #1
        mov     r2, r1
        bl      put2
        movs    r2, #'s'
        strb    r2, [r0], #1
        b       9f
1:      @ 1 h or more: "%uh%02um"
        movs    r2, #0                          @ r2 = hours, r3 = minutes left over
2:      cmp     r3, #60
        blo     3f
        subs    r3, #60
        adds    r2, #1
        b       2b
3:      cmp     r2, #10
        bhs     4f
        adds    r2, #'0'                        @ 1..9 h: one digit
        strb    r2, [r0], #1
        b       5f
4:      bl      put2                            @ 10..18 h: two digits
5:      movs    r2, #'h'
        strb    r2, [r0], #1
        mov     r2, r3
        bl      put2
        movs    r2, #'m'
        strb    r2, [r0], #1
9:      movs    r2, #0
        strb    r2, [r0]                        @ NUL (at most buf[6]; the stock code sets buf[6] = 0 anyway)
        b.w     resume_lvtime

@ put2: two decimal digits of r2 (0..99) to [r0], r0 += 2. Clobbers r2, r12.
        .thumb_func
put2:
        mov.w   r12, #'0'
1:      cmp     r2, #10
        blo     2f
        subs    r2, #10
        add     r12, r12, #1
        b       1b
2:      strb    r12, [r0], #1
        adds    r2, #'0'
        strb    r2, [r0], #1
        bx      lr

cave_code_end:
        .org    CAVE_HI - B_VA                  @ assembler error here if this outgrows its part of the cave
