# read-only: map accesses to the LV info struct 0x102b97f4 (+ its copy 0x102b98f4) in B.
# For every literal load of a value in [LO, HI), sweep forward linearly, track the base reg (and copies /
# add-immediate derivations), record [base + off] accesses with size. Heuristic survey, not a proof.
import struct, sys, collections
import capstone as cs
from capstone import arm
B_VA = 0x90020000
LO, HI = 0x102b97f4, 0x102b99f4
b = open('fw/dec/D7200_0104/2_b1230_104.bin', 'rb').read()
md = cs.Cs(cs.CS_ARCH_ARM, cs.CS_MODE_THUMB); md.detail = True
lit = {}
for i in range(0, len(b) - 3, 4):
    v = struct.unpack_from('<I', b, i)[0]
    if LO <= v < HI: lit[B_VA + i] = v
loads = []
for i in range(0, len(b) - 3, 2):
    h = struct.unpack_from('<H', b, i)[0]; pc = B_VA + i
    if (h & 0xf800) == 0x4800:
        t = ((pc + 4) & ~3) + (h & 0xff) * 4
        if t in lit: loads.append((pc, (h >> 8) & 7, lit[t]))
    if (h & 0xff7f) == 0xf85f:
        h2 = struct.unpack_from('<H', b, i + 2)[0]; imm = h2 & 0xfff
        t = ((pc + 4) & ~3) + (imm if h & 0x80 else -imm)
        if t in lit: loads.append((pc, h2 >> 12, lit[t]))
acc = collections.defaultdict(set)   # struct offset (rel LO) -> {(size, kind, pc)}
SZ = {'ldrb':1,'strb':1,'ldrsb':1,'ldrh':2,'strh':2,'ldrsh':2,'ldr':4,'str':4,'ldrd':8,'strd':8,'ldm':0,'stm':0}
other = []
for pc, rd, val in loads:
    off0 = pc - B_VA
    tracked = {rd: val - LO}
    n = 0
    for ins in md.disasm(b[off0:off0 + 0x400], pc):
        n += 1
        if ins.address == pc: continue
        if n > 120 or not tracked: break
        mn = ins.mnemonic.split('.')[0]
        ops = ins.operands
        base_mn = mn.rstrip('w') if mn not in ('strw',) else mn
        m = mn
        for k in ('ldrsb','ldrsh','ldrb','ldrh','ldrd','strb','strh','strd','ldr','str'):
            if m.startswith(k): m = k; break
        if m in SZ and ops and ops[-1].type == arm.ARM_OP_MEM:
            mo = ops[-1].mem
            r = ins.reg_name(mo.base) if mo.base else None
            rn = int(r[1:]) if r and r[0]=='r' and r[1:].isdigit() else {'sb':9,'sl':10,'fp':11,'ip':12,'lr':14}.get(r, -1)
            if rn in tracked and mo.index == 0:
                acc[tracked[rn] + mo.disp].add((SZ[m], m, hex(ins.address)))
            elif rn in tracked and mo.index != 0:
                other.append((hex(ins.address), ins.mnemonic, ins.op_str, 'indexed'))
        # passing base as argument / add derivation / mov copy
        rregs, wregs = ins.regs_access()
        def num(x):
            s = ins.reg_name(x); return int(s[1:]) if s[0]=='r' and s[1:].isdigit() else {'sb':9,'sl':10,'fp':11,'ip':12,'lr':14,'sp':13,'pc':15}.get(s, -1)
        wn = [num(x) for x in wregs]
        if mn in ('mov','movs') and len(ops)==2 and ops[1].type==arm.ARM_OP_REG and num(ops[1].reg) in tracked:
            tracked[num(ops[0].reg)] = tracked[num(ops[1].reg)]; continue
        if mn in ('add','adds','addw') and len(ops)==3 and ops[2].type==arm.ARM_OP_IMM and num(ops[1].reg) in tracked:
            tracked[num(ops[0].reg)] = tracked[num(ops[1].reg)] + ops[2].imm; continue
        if mn in ('add','adds','addw') and len(ops)==2 and ops[1].type==arm.ARM_OP_IMM and num(ops[0].reg) in tracked:
            tracked[num(ops[0].reg)] += ops[1].imm; continue
        if mn in ('bl','blx'):
            for r in list(tracked):
                if r <= 3:
                    other.append((hex(ins.address), 'call with base in r%d (+0x%x)' % (r, tracked[r]), ins.op_str, ''))
            for r in (0,1,2,3,12,14): tracked.pop(r, None)
            continue
        for w in wn:
            if w in tracked and not (m in SZ and ops and ops[-1].type==arm.ARM_OP_MEM and ops[-1].mem.base and num(ops[-1].mem.base)==w and ins.writeback): tracked.pop(w, None)
        if mn in ('pop','bx') and ('pc' in ins.op_str or mn=='bx'): break
print('literal loads:', len(loads))
for o in sorted(acc):
    s = acc[o]
    print('+0x%03x' % o, sorted({(z, k) for z, k, _ in s}), ' '.join(sorted({p for _, _, p in s})[:6]), '…' if len(s) > 6 else '')
print('--- calls / indexed (whole-struct users):')
for x in other: print(*x)
