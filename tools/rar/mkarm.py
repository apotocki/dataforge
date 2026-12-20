# Copyright (c) 2026 Alexander Pototskiy
# Distributed under the Boost Software License, Version 1.0 (LICENSE_1_0.txt or http://www.boost.org/LICENSE_1_0.txt)
#
# Makes a RAR 5 archive whose compressed stream uses the ARM filter (rar 7.20 never chooses it).
# Literals and matches of distance 1 and 2 with fixed Huffman tables; filters declared at or before their start.
# usage: mkarm.py input out.rar [-v1] [-b block] [filter_start:length ...]   (positions in the file)
# -v1: the algorithm version 1 of RAR 7 (80 distance slots); -b: the output bytes per block (default 65536).
# Every block carries the tables: unrar 7.20 misreads the blocks without them that this script once wrote.
import sys, zlib

def vint(v):
    out = bytearray()
    while True:
        b = v & 0x7f
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)

def header(body):
    data = vint(len(body)) + body
    return zlib.crc32(data).to_bytes(4, 'little') + data

class BW:
    def __init__(s): s.bits = []
    def put(s, v, n):
        for i in range(n - 1, -1, -1): s.bits.append((v >> i) & 1)
    def code(s, codes, sym):
        c, n = codes[sym]
        s.put(c, n)
    def bytes(s):
        b = bytearray()
        for i in range(0, len(s.bits), 8):
            chunk = s.bits[i:i + 8]
            v = 0
            for j, x in enumerate(chunk): v |= x << (7 - j)
            b.append(v)
        last = len(s.bits) % 8 or 8
        return bytes(b), last

def canon(lengths):
    codes = {}
    code = 0
    for l in range(1, 16):
        for s, sl in enumerate(lengths):
            if sl == l:
                codes[s] = (code, l)
                code += 1
        code <<= 1
    return codes

args = sys.argv[3:]
V1 = '-v1' in args
if V1: args.remove('-v1')
BLOCK = 65536
if '-b' in args:
    i = args.index('-b'); BLOCK = int(args[i + 1]); del args[i:i + 2]
NC, DC, LDC, RC = 306, 80 if V1 else 64, 16, 44
main = [0] * (NC + DC + LDC + RC)
for i in range(248): main[i] = 8
for i in list(range(248, 258)) + list(range(262, 268)): main[i] = 9  # literals, filter, repeat, lengths 2-7
main[NC] = main[NC + 1] = 2; main[NC + DC - 1] = 1  # distances 1 and 2; the last slot (unused) shifts their codes: marks the table size
main[NC + DC] = main[NC + DC + 1] = 1
main[NC + DC + LDC] = main[NC + DC + LDC + 1] = 1
lit = canon(main[:NC])
dsl = {NC + k: v for k, v in canon(main[NC:NC + DC]).items()}

bl = [4] * 12 + [5] * 8  # pre-table: symbols 0..19
pre = canon(bl)

def tables(w):
    for v in bl: w.put(v, 4)
    i = 0
    while i < len(main):
        if main[i] == 0:
            j = i
            while j < len(main) and main[j] == 0: j += 1
            run = j - i
            while run >= 11:
                n = min(run, 138)
                w.code(pre, 19); w.put(n - 11, 7); run -= n; i += n
            if run >= 3:
                w.code(pre, 18); w.put(run - 3, 3); i += run; run = 0
            while run:
                w.code(pre, 0); i += 1; run -= 1
        else:
            w.code(pre, main[i]); i += 1

def fnum(w, v):
    n = 1 if v < 1 << 8 else 2 if v < 1 << 16 else 3 if v < 1 << 24 else 4
    w.put(n - 1, 2)
    for k in range(n): w.put((v >> (8 * k)) & 0xff, 8)

def arm_fwd(d, start, length):
    for i in range(0, length - 3, 4):
        p = start + i
        if d[p + 3] == 0xeb:
            off = int.from_bytes(d[p:p + 3], 'little')
            off = (off + (p // 4)) & 0xffffff
            d[p:p + 3] = off.to_bytes(3, 'little')

src = open(sys.argv[1], 'rb').read()
filters = [tuple(int(x) for x in a.split(':')) for a in args]
enc = bytearray(src)
for s, l in filters: arm_fwd(enc, s, l)

# blocks of at most 64 KiB of output each; the first carries the tables
blocks = []
pos = 0
fi = 0
first = True
while pos < len(enc) or first:
    w = BW()
    tables(w)
    end = min(len(enc), pos + BLOCK)
    while pos < end:
        while fi < len(filters) and filters[fi][0] == pos:
            w.code(lit, 256); fnum(w, 0); fnum(w, filters[fi][1]); w.put(3, 3); fi += 1
        # declare a filter a little before its start, too (start relative to the position)
        if fi < len(filters) and 0 < filters[fi][0] - pos <= 100 and filters[fi][0] - pos == 37:
            w.code(lit, 256); fnum(w, 37); fnum(w, filters[fi][1]); w.put(3, 3); fi += 1
        # a match of distance 1 or 2 (not across a filter start, which must be declared at its position)
        stops = [end]
        if fi < len(filters):
            stops.append(filters[fi][0])
            if filters[fi][0] - 37 > pos: stops.append(filters[fi][0] - 37)
        lim = min(stops) - pos
        m = 0
        for dist in (1, 2):
            if pos < dist: continue
            k = 0
            while k < min(7, lim) and enc[pos + k] == enc[pos + k - dist]: k += 1
            if k >= 2 and k > m: m, md = k, dist
        if m:
            w.code(lit, 262 + m - 2); w.code(dsl, NC + md - 1); pos += m; continue
        w.code(lit, enc[pos]); pos += 1
    body, last = w.bytes()
    flags = (last - 1) | 0x80 | (0x40 if pos >= len(enc) else 0)
    sz = len(body)
    nb = 1 if sz < 1 << 8 else 2 if sz < 1 << 16 else 3
    flags |= (nb - 1) << 3
    szb = sz.to_bytes(nb, 'little')
    chk = 0x5a ^ flags
    for b in szb: chk ^= b
    blocks.append(bytes([flags, chk]) + szb + body)
    first = False
packed = b''.join(blocks)

name = b'arm.bin'
ci = (1 if V1 else 0) | (3 << 7) | (6 << 10)   # method 3, dictionary 8 MiB
fh = vint(2) + vint(0x02) + vint(len(packed)) + vint(0x04) + vint(len(src)) + vint(0o644) \
    + zlib.crc32(src).to_bytes(4, 'little') + vint(ci) + vint(1) + vint(len(name)) + name
arc = b'Rar!\x1a\x07\x01\x00' + header(vint(1) + vint(0) + vint(0)) + header(fh) + packed \
    + header(vint(5) + vint(0) + vint(0))
open(sys.argv[2], 'wb').write(arc)
print(len(src), len(packed), len(filters))
