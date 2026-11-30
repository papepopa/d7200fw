# read-only: find movw Rd,#imm16 (T3) and 16-bit-reachable mov for given imm values in B
import sys, struct
B_VA = 0x90020000
b = open('fw/dec/D7200_0104/2_b1230_104.bin', 'rb').read()
want = {int(x, 16) for x in sys.argv[1:]}
for i in range(0, len(b) - 3, 2):
    h = struct.unpack_from('<H', b, i)[0]
    if (h & 0xfbf0) == 0xf240:
        h2 = struct.unpack_from('<H', b, i + 2)[0]
        if h2 & 0x8000: continue
        imm = (h & 15) << 12 | ((h >> 10) & 1) << 11 | ((h2 >> 12) & 7) << 8 | (h2 & 0xff)
        if imm in want: print(hex(B_VA + i), 'movw r%d,#0x%x' % ((h2 >> 8) & 15, imm))
