# read-only: 32-bit ldrh/strh/ldrsh Rt,[Rn,#0xaa] in B, with nearest literal 0x102b97f4 load within 0x600 bytes before
import struct
B_VA = 0x90020000
b = open('fw/dec/D7200_0104/2_b1230_104.bin', 'rb').read()
lits = [B_VA + i for i in range(0, len(b) - 3, 4) if struct.unpack_from('<I', b, i)[0] == 0x102b97f4]
# ldr literal refs to those lits (16-bit T1 and 32-bit T2)
refs = []
ls = set(lits)
for i in range(0, len(b) - 3, 2):
    h = struct.unpack_from('<H', b, i)[0]; pc = B_VA + i
    if (h & 0xf800) == 0x4800 and ((pc + 4) & ~3) + (h & 0xff) * 4 in ls: refs.append(pc)
    if (h & 0xff7f) == 0xf85f:
        h2 = struct.unpack_from('<H', b, i + 2)[0]; imm = h2 & 0xfff
        t = ((pc + 4) & ~3) + (imm if h & 0x80 else -imm)
        if t in ls: refs.append(pc)
import bisect
for i in range(0, len(b) - 3, 2):
    h = struct.unpack_from('<H', b, i)[0]
    if (h & 0xfff0) in (0xf8b0, 0xf8a0, 0xf9b0):
        h2 = struct.unpack_from('<H', b, i + 2)[0]
        if (h2 & 0xfff) == 0xaa:
            pc = B_VA + i
            k = bisect.bisect_right(refs, pc) - 1
            if k >= 0 and pc - refs[k] < 0x600:
                op = {0xf8b0: 'ldrh', 0xf8a0: 'strh', 0xf9b0: 'ldrsh'}[h & 0xfff0]
                print(hex(pc), op, 'r%d,[r%d,#0xaa]' % (h2 >> 12, h & 15), 'lit-load at', hex(refs[k]))
