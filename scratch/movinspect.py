#!/usr/bin/env python3
"""Scratch: read-only QuickTime atom walker. Opens the file 'rb' only."""
import struct, sys
CONTAINERS = {b'moov', b'trak', b'mdia', b'minf', b'stbl', b'dinf', b'edts', b'udta'}
def walk(f, start, end, depth, out):
    pos = start
    while pos + 8 <= end:
        f.seek(pos)
        hdr = f.read(16)
        size, typ = struct.unpack('>I4s', hdr[:8])
        hl = 8
        if size == 1:
            size = struct.unpack('>Q', hdr[8:16])[0]; hl = 16
        elif size == 0:
            size = end - pos
        out.append((depth, pos, size, typ, hl))
        if typ in CONTAINERS:
            walk(f, pos + hl, pos + size, depth + 1, out)
        if size < 8: print('bad size at', hex(pos)); break
        pos += size
    return out
def main(p):
    with open(p, 'rb') as f:
        f.seek(0, 2); flen = f.tell()
        atoms = walk(f, 0, flen, 0, [])
        print(f'file length {flen} ({flen:#x})')
        f.seek(0); print('first 0x30 bytes:', f.read(0x30).hex(' ', 4))
        for d, pos, size, typ, hl in atoms:
            extra = ''
            if typ in (b'stco', b'co64', b'stsz', b'stsc', b'stts', b'stss', b'hdlr', b'mdhd', b'mvhd', b'tkhd', b'stsd', b'ftyp'):
                f.seek(pos + hl); body = f.read(min(size - hl, 64))
                if typ == b'ftyp':
                    extra = f' major={body[:4]} minor={body[4:8].hex()} compat={[body[i:i+4] for i in range(8, len(body), 4)]}'
                if typ in (b'stco', b'co64'):
                    n = struct.unpack('>I', body[4:8])[0]
                    w = 4 if typ == b'stco' else 8
                    f.seek(pos + hl + 8); arr = f.read(n * w)
                    vals = struct.unpack(f'>{n}{"I" if w == 4 else "Q"}', arr)
                    mono = all(vals[i] < vals[i+1] for i in range(n - 1))
                    extra = f' entries={n} first={vals[0]:#x} last={vals[-1]:#x} monotonic={mono}'
                if typ == b'stsz':
                    ss, n = struct.unpack('>II', body[4:12])
                    extra = f' sample_size={ss} count={n}'
                if typ == b'stsc':
                    n = struct.unpack('>I', body[4:8])[0]
                    f.seek(pos + hl + 8); ent = struct.unpack(f'>{3*min(n,4)}I', f.read(12 * min(n, 4)))
                    extra = f' entries={n} first={ent[:6]}'
                if typ == b'hdlr':
                    extra = f' handler={body[8:12]} {body[12:16]}'
                if typ == b'stsd':
                    extra = f' fmt={body[12:16]}'
                if typ == b'mdhd' or typ == b'mvhd':
                    ts, dur = struct.unpack('>II', body[12:20])
                    extra = f' timescale={ts} duration={dur} ({dur/ts:.3f}s)'
            print(f'{"  "*d}{typ.decode("latin1")} @{pos:#x} size={size} ({size:#x}) hdr={hl}{extra}')
main(sys.argv[1])
