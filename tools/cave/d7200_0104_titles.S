@ d7200_0104_titles.S: menu titles get " :3" (English + German), Nikon D7200 C 1.04 B firmware.
@ spec-name: Menu titles :3 (English + German)
@ spec-notes: The 8 menu-title strings (IDs 267 493 701 820 836 837 1385 1386) get " :3" appended in English (language index 1) and German (index 2). A hook at the return of the UI text getter FUN_90130304(lang, id, &ptr, &len) points ptr/len at copies in the code cave. Every other string and language is untouched. NOT camera-tested.
@
@ Built by tools/cave/mkspec.py (same layout rules as d7200_0104_co64.S: one .text section = the
@ B block, branches resolved by llvm-mc, SITE lines checked against the firmware).
@ Cave use: 0x90277000.. (the last 4 KiB). co64 uses 0x90275000..0x9027532e, so both can be combined.
@
@ Text getter FUN_90130304 (all UI text goes through it, via FUN_90114dd0 / FUN_90114c88):
@   push.w {r0-r8, lr}; r4 = lang (index into the 36 per-language string tables), r5 = &ptr, r6 = &len,
@   [sp+4] = string id after FUN_90130028 clamped it; stores *r5 = text + off[id], *r6 = byte length,
@   then pop.w {r0-r8, pc}. Strings are UTF-16LE, not NUL-terminated.

        .syntax unified
        .thumb
        .text

        .set    B_VA,     0x90020000
        .set    CAVE_LO,  0x90277000
        .set    CAVE_HI,  0x90278000
        .set    TITLE_COUNT, 16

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
        .endm

@ ------------------------------------------------------------------ patch site

        SITE getret, 0x9013033c, 4, 0x90130304, 0x90130340   @ orig bde8ff81 | UI text getter return: pop.w {r0-r8,pc} -> b.w title_hook
        b.w     title_hook
        ENDSITE getret

@ ------------------------------------------------------------------ cave

        .org    CAVE_LO - B_VA
cave_start:

@ title_hook: entered by b.w from 0x9013033c, still inside FUN_90130304's frame.
@ If (id, lang) is in title_tab, replace *ptr / *len with the cave copy. Then return exactly like
@ the stock code (the pop restores r0-r8, so r0-r3 and r12 are free to use).
        .p2align 2
        .thumb_func
title_hook:
        ldr     r0, [sp, #4]                    @ string id
        adr     r1, title_tab
        mov     r12, r1                         @ table base (string offsets are relative to it)
        movs    r2, #TITLE_COUNT
1:      ldrh    r3, [r1, #0]                    @ entry id
        cmp     r3, r0
        itt     eq
        ldrheq  r3, [r1, #2]                    @ entry language
        cmpeq   r3, r4
        beq     2f
        adds    r1, #8
        subs    r2, #1
        bne     1b
        b       9f
2:      ldrh    r3, [r1, #4]
        add     r3, r3, r12
        str     r3, [r5]                        @ *ptr = cave copy
        ldrh    r3, [r1, #6]
        str     r3, [r6]                        @ *len = its byte length
9:
replay_getret:
        pop.w   {r0, r1, r2, r3, r4, r5, r6, r7, r8, pc}

@ ------------------------------------------------------------------ data (not code)

        .p2align 2
cave_data:
title_tab:                                      @ {u16 id, u16 lang, u16 offset from title_tab, u16 bytes}
        .short  267, 1, str_1_267 - title_tab, str_1_267_end - str_1_267    @ English: "PLAYBACK MENU :3"
        .short  493, 1, str_1_493 - title_tab, str_1_493_end - str_1_493    @ English: "CUSTOM SETTING MENU :3"
        .short  701, 1, str_1_701 - title_tab, str_1_701_end - str_1_701    @ English: "SETUP MENU :3"
        .short  820, 1, str_1_820 - title_tab, str_1_820_end - str_1_820    @ English: "RETOUCH MENU :3"
        .short  836, 1, str_1_836 - title_tab, str_1_836_end - str_1_836    @ English: "RECENT SETTINGS :3"
        .short  837, 1, str_1_837 - title_tab, str_1_837_end - str_1_837    @ English: "MY MENU :3"
        .short  1385, 1, str_1_1385 - title_tab, str_1_1385_end - str_1_1385    @ English: "PHOTO SHOOTING MENU :3"
        .short  1386, 1, str_1_1386 - title_tab, str_1_1386_end - str_1_1386    @ English: "MOVIE SHOOTING MENU :3"
        .short  267, 2, str_2_267 - title_tab, str_2_267_end - str_2_267    @ German: "WIEDERGABE :3"
        .short  493, 2, str_2_493 - title_tab, str_2_493_end - str_2_493    @ German: "INDIVIDUALFUNKTIONEN :3"
        .short  701, 2, str_2_701 - title_tab, str_2_701_end - str_2_701    @ German: "SYSTEM :3"
        .short  820, 2, str_2_820 - title_tab, str_2_820_end - str_2_820    @ German: "BILDBEARBEITUNG :3"
        .short  836, 2, str_2_836 - title_tab, str_2_836_end - str_2_836    @ German: "LETZTE EINSTELLUNGEN :3"
        .short  837, 2, str_2_837 - title_tab, str_2_837_end - str_2_837    @ German: "MEIN MENÜ :3"
        .short  1385, 2, str_2_1385 - title_tab, str_2_1385_end - str_2_1385    @ German: "FOTOAUFNAHME :3"
        .short  1386, 2, str_2_1386 - title_tab, str_2_1386_end - str_2_1386    @ German: "FILMAUFNAHME :3"
title_tab_end:
        .if (title_tab_end - title_tab) != TITLE_COUNT * 8
        .error "TITLE_COUNT does not match title_tab"
        .endif
str_1_267:  @ "PLAYBACK MENU :3"
        .short  0x0050, 0x004c, 0x0041, 0x0059, 0x0042, 0x0041, 0x0043, 0x004b, 0x0020, 0x004d, 0x0045, 0x004e, 0x0055, 0x0020, 0x003a, 0x0033
str_1_267_end:
str_1_493:  @ "CUSTOM SETTING MENU :3"
        .short  0x0043, 0x0055, 0x0053, 0x0054, 0x004f, 0x004d, 0x0020, 0x0053, 0x0045, 0x0054, 0x0054, 0x0049, 0x004e, 0x0047, 0x0020, 0x004d, 0x0045, 0x004e, 0x0055, 0x0020, 0x003a, 0x0033
str_1_493_end:
str_1_701:  @ "SETUP MENU :3"
        .short  0x0053, 0x0045, 0x0054, 0x0055, 0x0050, 0x0020, 0x004d, 0x0045, 0x004e, 0x0055, 0x0020, 0x003a, 0x0033
str_1_701_end:
str_1_820:  @ "RETOUCH MENU :3"
        .short  0x0052, 0x0045, 0x0054, 0x004f, 0x0055, 0x0043, 0x0048, 0x0020, 0x004d, 0x0045, 0x004e, 0x0055, 0x0020, 0x003a, 0x0033
str_1_820_end:
str_1_836:  @ "RECENT SETTINGS :3"
        .short  0x0052, 0x0045, 0x0043, 0x0045, 0x004e, 0x0054, 0x0020, 0x0053, 0x0045, 0x0054, 0x0054, 0x0049, 0x004e, 0x0047, 0x0053, 0x0020, 0x003a, 0x0033
str_1_836_end:
str_1_837:  @ "MY MENU :3"
        .short  0x004d, 0x0059, 0x0020, 0x004d, 0x0045, 0x004e, 0x0055, 0x0020, 0x003a, 0x0033
str_1_837_end:
str_1_1385:  @ "PHOTO SHOOTING MENU :3"
        .short  0x0050, 0x0048, 0x004f, 0x0054, 0x004f, 0x0020, 0x0053, 0x0048, 0x004f, 0x004f, 0x0054, 0x0049, 0x004e, 0x0047, 0x0020, 0x004d, 0x0045, 0x004e, 0x0055, 0x0020, 0x003a, 0x0033
str_1_1385_end:
str_1_1386:  @ "MOVIE SHOOTING MENU :3"
        .short  0x004d, 0x004f, 0x0056, 0x0049, 0x0045, 0x0020, 0x0053, 0x0048, 0x004f, 0x004f, 0x0054, 0x0049, 0x004e, 0x0047, 0x0020, 0x004d, 0x0045, 0x004e, 0x0055, 0x0020, 0x003a, 0x0033
str_1_1386_end:
str_2_267:  @ "WIEDERGABE :3"
        .short  0x0057, 0x0049, 0x0045, 0x0044, 0x0045, 0x0052, 0x0047, 0x0041, 0x0042, 0x0045, 0x0020, 0x003a, 0x0033
str_2_267_end:
str_2_493:  @ "INDIVIDUALFUNKTIONEN :3"
        .short  0x0049, 0x004e, 0x0044, 0x0049, 0x0056, 0x0049, 0x0044, 0x0055, 0x0041, 0x004c, 0x0046, 0x0055, 0x004e, 0x004b, 0x0054, 0x0049, 0x004f, 0x004e, 0x0045, 0x004e, 0x0020, 0x003a, 0x0033
str_2_493_end:
str_2_701:  @ "SYSTEM :3"
        .short  0x0053, 0x0059, 0x0053, 0x0054, 0x0045, 0x004d, 0x0020, 0x003a, 0x0033
str_2_701_end:
str_2_820:  @ "BILDBEARBEITUNG :3"
        .short  0x0042, 0x0049, 0x004c, 0x0044, 0x0042, 0x0045, 0x0041, 0x0052, 0x0042, 0x0045, 0x0049, 0x0054, 0x0055, 0x004e, 0x0047, 0x0020, 0x003a, 0x0033
str_2_820_end:
str_2_836:  @ "LETZTE EINSTELLUNGEN :3"
        .short  0x004c, 0x0045, 0x0054, 0x005a, 0x0054, 0x0045, 0x0020, 0x0045, 0x0049, 0x004e, 0x0053, 0x0054, 0x0045, 0x004c, 0x004c, 0x0055, 0x004e, 0x0047, 0x0045, 0x004e, 0x0020, 0x003a, 0x0033
str_2_836_end:
str_2_837:  @ "MEIN MENÜ :3"
        .short  0x004d, 0x0045, 0x0049, 0x004e, 0x0020, 0x004d, 0x0045, 0x004e, 0x00dc, 0x0020, 0x003a, 0x0033
str_2_837_end:
str_2_1385:  @ "FOTOAUFNAHME :3"
        .short  0x0046, 0x004f, 0x0054, 0x004f, 0x0041, 0x0055, 0x0046, 0x004e, 0x0041, 0x0048, 0x004d, 0x0045, 0x0020, 0x003a, 0x0033
str_2_1385_end:
str_2_1386:  @ "FILMAUFNAHME :3"
        .short  0x0046, 0x0049, 0x004c, 0x004d, 0x0041, 0x0055, 0x0046, 0x004e, 0x0041, 0x0048, 0x004d, 0x0045, 0x0020, 0x003a, 0x0033
str_2_1386_end:
cave_code_end:
        .org    CAVE_HI - B_VA                  @ assembler error here if this outgrows its part of the cave
