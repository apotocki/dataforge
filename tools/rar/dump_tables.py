# Copyright (c) 2026 Alexander Pototskiy
# Distributed under the Boost Software License, Version 1.0 (LICENSE_1_0.txt or http://www.boost.org/LICENSE_1_0.txt)
#
# Analyzes the first compressed block of the first file entry of a RAR 5 archive.
# usage: dump_tables.py archive NC DC LDC RC [nsym]   (version 0: 306 64 16 44; version 1 of RAR 7: 306 80 16 44)
# The table sizes are right when each table's Kraft sum is 1 and the first symbols decode to the file's bytes.
import sys

def vint(d, p):
    v = s = 0
    while True:
        b = d[p]; p += 1
        v |= (b & 0x7f) << s; s += 7
        if not b & 0x80: return v, p

d = open(sys.argv[1], 'rb').read(1 << 22)
NC, DC, LDC, RC = (int(x) for x in sys.argv[2:6])
nsym = int(sys.argv[6]) if len(sys.argv) > 6 else 40
p = 8
while True:
    p0 = p + 4
    hsize, q = vint(d, p0)
    hend = q + hsize
    typ, q = vint(d, q)
    flags, q = vint(d, q)
    extra = dsize = 0
    if flags & 1: extra, q = vint(d, q)
    if flags & 2: dsize, q = vint(d, q)
    if typ == 2:
        ff, q = vint(d, q); us, q = vint(d, q); at, q = vint(d, q)
        if ff & 2: q += 4
        if ff & 4: q += 4
        ci, q = vint(d, q)
        print('ci=%x ver=%d dictbits=%d frac=%d' % (ci, ci & 0x3f, (ci >> 10) & 0x1f, (ci >> 15) & 0x1f))
        data = d[hend:hend + dsize]
        break
    p = hend + dsize

class BR:
    def __init__(s, b): s.b = b; s.p = 0
    def get(s, n):
        v = 0
        for _ in range(n):
            v = (v << 1) | ((s.b[s.p >> 3] >> (7 - (s.p & 7))) & 1); s.p += 1
        return v

def canon(lengths):
    codes = {}; code = 0
    for l in range(1, 16):
        for s, sl in enumerate(lengths):
            if sl == l: codes[(l, code)] = s; code += 1
        code <<= 1
    return codes

def dec(br, codes):
    c = 0
    for l in range(1, 16):
        c = (c << 1) | br.get(1)
        if (l, c) in codes: return codes[(l, c)]
    raise Exception('bad code at %d' % br.p)

fl = data[0]; chk = data[1]
nb = ((fl >> 3) & 3) + 1
bsize = int.from_bytes(data[2:2 + nb], 'little')
print('block flags=%02x size=%d' % (fl, bsize))
br = BR(data[2 + nb:])
bl = []
while len(bl) < 20:
    v = br.get(4)
    if v == 15:
        z = br.get(4)
        if z == 0: bl.append(15)
        else: bl += [0] * min(z + 2, 20 - len(bl))
    else: bl.append(v)
print('pre', bl)
bd = canon(bl)
N = NC + DC + LDC + RC
t = []
while len(t) < N:
    n = dec(br, bd)
    if n < 16: t.append(n)
    elif n < 18:
        k = br.get(3) + 3 if n == 16 else br.get(7) + 11
        t += [t[-1]] * min(k, N - len(t))
    else:
        k = br.get(3) + 3 if n == 18 else br.get(7) + 11
        t += [0] * min(k, N - len(t))
print('tables end bit', br.p)
def summ(x): return 'n=%d nz=%d kraft=%.4f last_nz=%d' % (len(x), sum(1 for v in x if v), sum(2.0 ** -v for v in x if v), max([i for i, v in enumerate(x) if v] or [-1]))
print('NC', summ(t[:NC])); print('DC', summ(t[NC:NC + DC]), t[NC:NC + DC])
print('LDC', summ(t[NC + DC:NC + DC + LDC]), t[NC + DC:NC + DC + LDC]); print('RC', summ(t[NC + DC + LDC:]))
lit = canon(t[:NC])
out = []
for i in range(nsym):
    s = dec(br, lit)
    out.append(s)
    if s >= 256: break
print(out)
print(bytes(x for x in out if x < 256))
