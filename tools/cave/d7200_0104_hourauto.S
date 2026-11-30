@ d7200_0104_hourauto.S: movie live-view time field in "auto" mode, Nikon D7200 C 1.04 B firmware.
@ spec-name: Movie time field auto mode (remaining idle, elapsed recording, 01h23m)
@ spec-notes: The movie live-view remaining-time widget (FUN_9019e45c, overlay item 0x19) shows the remaining time while idle and the elapsed recording time while recording ([0x102b97f4+0x68] not 0/3, [+0xb8] == 0). Elapsed = min([0x100bda90], [0x101f0630+0x3c]) ms / 1000, the same source and cap as the stock writer of property 0xef0d. Format: "%02uh%02um" (e.g. 01h23m) from 1 h up, else the stock "%02um%02us" (e.g. 59m59s). Replaces d7200_0104_hourfield.S at the same site and cave. No new memory, no calls. NOT camera-tested.
@
@ Built by tools/cave/mkspec.py (same layout rules as d7200_0104_co64.S / _titles.S / _hourfield.S: one .text
@ section = the B block, branches resolved by llvm-mc, SITE lines checked against the firmware).
@ Cave use: 0x90277800..0x90278000 (the same part as hourfield.S, which this replaces; use one or the other).
@ co64 uses 0x90275000..0x902753ea, titles 0x90277000..0x902772c0.
@
@ Stock code (FUN_9019e45c, frame push.w {r1-r11, lr}, buffer sp+4..sp+0xb = 8 B):
@   0x9019e4a4  ldr r4, =0x102b97f4                   LV status struct (r4 holds it on both paths to the site)
@   0x9019e4ac  ldrh.w r9, [r4, #0xaa]               remaining seconds (u16; skipped when [+0xb8] != 0 -> r9 = 0)
@   0x9019e4b4  blx 0x9015e4d8 (r9 / 60)             r0 = minutes, r1 = seconds (remainder)
@   0x9019e4bc  mov r3, r0                            r3 = minutes
@   0x9019e4c8  [+0xb8] != 0 -> site;  0x9019e4d0  [+0x69] == 0 -> site;  else "--m--s" (untouched)
@   0x9019e5ba  str r1,[sp]; movs r1,#7; adr r2,"%02um%02us"; add r0,sp,#4; blx snprintf   <- this site
@   0x9019e5c6  movs r0,#0; add r3,sp,#4; strb r0,[sp,#0xa]; str r5,[sp]; b 0x9019e4d6
@   0x9019e4d6  FUN_9019ced6(0x34, 0x19, 7, buf, style)   draws the text
@
@ Recording state: [0x102b97f4+0x68] (strb at 0x901b6394 from FUN_901a3728 = [0x102b9784+0x42]). The stock
@ low-time check FUN_901b84da only warns (<= 30 s / <= 60 s) when it is not 0 and not 3, so "not 0/3" is read
@ as "recording" (medium confidence; camera check). [+0xb8] != 0 keeps the stock forced 00m00s.
@ Elapsed: [0x100bda90] (= [0x100bda68+0x28], read by FUN_90089100), capped at [0x101f0630+0x3c] (clip limit
@ incl. card space) and cut to whole seconds, exactly as the stock 0xef0d writer at 0x90111db0 does.
@ Both are fixed RAM (MMU: privileged RW). Seconds are also capped at 65535 like the stock u16 field, so the
@ longest text is "18h12m" (6 chars); with the xl clip cap (9:00:00) the most is "09h00m".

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
@ In: r4 = 0x102b97f4, r3 = remaining minutes, r1 = remaining seconds (0..59). Writes the text + NUL to sp+4.
@ Uses r0-r3, r12, lr only (the stock snprintf call it replaces clobbers the same caller-saved set).
        .p2align 2
        .thumb_func
lvtime_hook:
        ldrb    r0, [r4, #0xb8]
        cbnz    r0, 8f                          @ stock forced-zero state: keep the stock text (00m00s)
        ldrb    r0, [r4, #0x68]
        cbz     r0, 8f                          @ 0 or 3: not recording -> remaining (r3:r1 as stock)
        cmp     r0, #3
        beq     8f
        @ recording: r3:r1 = elapsed minutes:seconds
        movw    r0, #0xda90
        movt    r0, #0x100b
        ldr     r0, [r0]                        @ elapsed ms
        movw    r2, #0x0630
        movt    r2, #0x101f
        ldr     r2, [r2, #0x3c]                 @ clip limit ms
        cmp     r0, r2
        it      hi
        movhi   r0, r2                          @ min(elapsed, limit), as the stock 0xef0d writer
        movw    r2, #0x4dd3
        movt    r2, #0x1062
        umull   r12, r2, r0, r2
        lsrs    r2, r2, #6                      @ r2 = ms / 1000 (exact for every u32)
        movw    r0, #0xffff
        cmp     r2, r0
        it      hi
        movhi   r2, r0                          @ cap at 65535 s, like the stock u16 field
        movw    r0, #0x8889
        movt    r0, #0x8888
        umull   r12, r3, r2, r0
        lsrs    r3, r3, #5                      @ r3 = s / 60
        movs    r0, #60
        mls     r1, r3, r0, r2                  @ r1 = s % 60
8:      add     r0, sp, #4                      @ r0 = write pointer into the stock buffer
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
1:      @ 1 h or more: "%02uh%02um"
        movs    r2, #0                          @ r2 = hours, r3 = minutes left over
2:      cmp     r3, #60
        blo     3f
        subs    r3, #60
        adds    r2, #1
        b       2b
3:      bl      put2                            @ hours, two digits (01..18)
        movs    r2, #'h'
        strb    r2, [r0], #1
        mov     r2, r3
        bl      put2
        movs    r2, #'m'
        strb    r2, [r0], #1
9:      movs    r2, #0
        strb    r2, [r0]                        @ NUL = buf[6]; the stock code sets buf[6] = 0 anyway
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
