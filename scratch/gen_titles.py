#!/usr/bin/env python3
"""Scratch, one-off: fill @@TITLE_DATA@@ in tools/cave/d7200_0104_titles.S from the stock strings."""
import struct
import sys

SRC = "tools/cave/d7200_0104_titles.S"
d = open("fw/dec/D7200_0104/2_b1230_104.bin", "rb").read()
B = 0x90020000
w = lambda o: struct.unpack_from("<I", d, o)[0]
IDS = [267, 493, 701, 820, 836, 837, 1385, 1386]
LANGS = {1: "English", 2: "German"}
SUFFIX = " :3"


def stock(lang, i):
    tab, txt = w(0xb05878 + 4 * lang) - B, w(0xb05908 + 4 * lang) - B
    return d[txt + w(tab + 4 * i):txt + w(tab + 4 * i + 4)].decode("utf-16-le")


tab, strs = [], []
for lang, lname in LANGS.items():
    for i in IDS:
        s = stock(lang, i) + SUFFIX
        lab = f"str_{lang}_{i}"
        tab.append(f"        .short  {i}, {lang}, {lab} - title_tab, {lab}_end - {lab}    @ {lname}: \"{s}\"")
        units = struct.unpack(f"<{len(s)}H", s.encode("utf-16-le"))
        strs.append(f"{lab}:  @ \"{s}\"\n        .short  " + ", ".join(f"0x{u:04x}" for u in units) + f"\n{lab}_end:")
out = ["title_tab:                                      @ {u16 id, u16 lang, u16 offset from title_tab, u16 bytes}"]
out += tab
out += ["title_tab_end:",
        "        .if (title_tab_end - title_tab) != TITLE_COUNT * 8",
        "        .error \"TITLE_COUNT does not match title_tab\"",
        "        .endif"]
out += strs
src = open(SRC).read()
assert src.count("@@TITLE_DATA@@") == 1
open(SRC, "w").write(src.replace("@@TITLE_DATA@@", "\n".join(out)))
print(len(tab), "entries written")
