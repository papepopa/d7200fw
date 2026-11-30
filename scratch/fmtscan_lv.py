# read-only: find printf-style strings in B that look like time formats, plus literal refs to them
import re, sys, struct
B_VA = 0x90020000
b = open('fw/dec/D7200_0104/2_b1230_104.bin', 'rb').read()
hits = []
for m in re.finditer(rb'[\x20-\x7e]*%[0-9]*[ud][\x20-\x7e]*\x00', b):
    s = m.group()[:-1]
    if re.search(rb'%[0-9]*[ud][hms:\'"]|[hms:]%', s) and len(s) < 40:
        hits.append((m.start(), s))
for off, s in hits:
    va = B_VA + off
    # literal-pool refs and adr-reachable refs: count aligned words equal to va
    lit = [B_VA + i for i in range(0, len(b) - 3, 4) if struct.unpack_from('<I', b, i)[0] == va]
    print(hex(va), s, 'lits:', [hex(x) for x in lit[:6]])
