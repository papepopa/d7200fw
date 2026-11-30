# read-only: find Thumb adr (16-bit T1, 32-bit T2/T3) refs to given B VAs
import sys, struct
B_VA = 0x90020000
b = open('fw/dec/D7200_0104/2_b1230_104.bin', 'rb').read()
tg = {int(x, 16) for x in sys.argv[1:]}
for i in range(0, len(b) - 3, 2):
    h = struct.unpack_from('<H', b, i)[0]
    pc = B_VA + i
    if (h & 0xf800) == 0xa000:
        t = ((pc + 4) & ~3) + (h & 0xff) * 4
        if t in tg: print(hex(pc), 'adr16 ->', hex(t))
    if (h & 0xfbff) in (0xf20f, 0xf2af):
        h2 = struct.unpack_from('<H', b, i + 2)[0]
        imm = ((h >> 10) & 1) << 11 | ((h2 >> 12) & 7) << 8 | (h2 & 0xff)
        base = (pc + 4) & ~3
        t = base + imm if (h & 0xfbff) == 0xf20f else base - imm
        if t in tg: print(hex(pc), 'adr32 ->', hex(t))
