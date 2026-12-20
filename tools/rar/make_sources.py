# Copyright (c) 2026 Alexander Pototskiy
# Distributed under the Boost Software License, Version 1.0 (LICENSE_1_0.txt or http://www.boost.org/LICENSE_1_0.txt)
#
# Writes the source files of the RAR test archives (deterministic):
#   make_sources.py vsrc DIR    the files of tests/test_rar_vectors.inc (text.txt, text2.txt, prog.x64, ...)
#   make_sources.py corpus DIR  the larger corpus compared with unrar (plus /usr/bin/ls and bash, a symlink)
#   make_sources.py arm FILE    arm.bin of the ARM vectors (= arm_code() of tests/test_rar.cpp)
#   make_sources.py stm FILE    the NTFS stream of stm.rar (= stm_text() of tests/test_rar.cpp)
# Dates and links are set by make_vectors.sh / make_corpus.sh.
import os, random, shutil, struct, sys

WORDS = [b"alpha ", b"beta ", b"gamma\n", b"delta ", b"epsilon ", b"zeta\t", b"eta ", b"theta "]


def rgb(n):
    d = bytearray()
    for i in range(n):
        d += bytes(((i * 3) & 0xff, (i * 5 + 7) & 0xff, (i // 3) & 0xff))
    return bytes(d)


def vsrc(d):
    os.makedirs(os.path.join(d, "sub"), exist_ok=True)
    r = random.Random(2026)
    t = b"".join(r.choice(WORDS) for _ in range(2000))
    w = lambda name, data: open(os.path.join(d, name), "wb").write(data)
    w("text.txt", t)
    w("text2.txt", t[:5000] + b"a different tail\n" + t[7000:9000])
    w("sub/small.txt", b"hello, rar\n")
    w("empty.txt", b"")
    # an x86-64 ELF header, then code with E8 / E9 rel32 calls among other instructions
    eh = bytearray(64)
    eh[0:4] = b"\x7fELF"; eh[4] = 2; eh[5] = 1; eh[6] = 1
    struct.pack_into("<HHI", eh, 16, 2, 62, 1)
    code = bytearray()
    targets = [r.randrange(-12000, 12000) for _ in range(40)]
    while len(code) < 12000:
        x = r.random()
        if x < 0.12:
            code += bytes([0xE8]) + struct.pack("<i", r.choice(targets) - len(code))
        elif x < 0.16:
            code += bytes([0xE9]) + struct.pack("<i", r.choice(targets) - len(code))
        else:
            code += bytes(r.choice([[0x48, 0x89, 0xc7], [0x31, 0xc0], [0x55], [0x5d], [0xc3], [0x48, 0x83, 0xec, 0x08], [0x90]]))
    w("prog.x64", bytes(eh) + bytes(code))
    w("sub/rgb.raw", rgb(5000))
    # for the RAR 4 vectors (not in the RAR 5 ones): 16-bit stereo samples of integer waves, a non-ASCII name
    a = bytearray()
    for i in range(2000):
        a += struct.pack("<hh", ((i * 37) % 2000) * 8 - 8000, ((i * 53) % 1500) * 10 - 7500)
    w("audio.raw", bytes(a))
    w("\u00fcn\u00ef\u6587.txt", "unicode name\n".encode())


def corpus(d):
    os.makedirs(os.path.join(d, "sub", "deeper"), exist_ok=True)
    r = random.Random(1)
    w = lambda name, data: open(os.path.join(d, name), "wb").write(data)
    w("text.txt", b"".join(r.choice(WORDS) for _ in range(200000)))
    w("random.bin", bytes(r.getrandbits(8) for _ in range(300000)))
    w("empty.txt", b"")
    w("sub/small.txt", b"hello, rar\n")
    w("sub/deeper/zeros.bin", bytes(2000000))
    w("sub/rgb.raw", rgb(400000))
    # 16-bit stereo "audio": two sines with a little noise (the audio filter of RAR 2.9-4.x)
    import math
    a = bytearray()
    for i in range(100000):
        for ch, f in ((0, 0.013), (1, 0.021)):
            v = int(9000 * math.sin(i * f) + r.randrange(-200, 200))
            a += struct.pack("<h", v)
    w("sub/audio.raw", bytes(a))
    for exe in ("ls", "bash"):
        p = shutil.which(exe)
        if p: shutil.copyfile(p, os.path.join(d, exe + ".x86"))


def arm(path):
    # words of a linear congruential generator, every fourth one an ARM BL instruction
    x = 1
    out = bytearray()
    for i in range(1500):
        x = (x * 1103515245 + 12345) & 0xffffffff
        if i % 4 == 1:
            v = 0xEB000000 | ((i * 40503) & 0xffffff)
        elif i % 4 == 3:
            v = 0 if i % 8 == 3 else 0x5a5a5a5a
        else:
            v = x ^ 0x01000000 if (x >> 24) == 0xEB else x
        out += v.to_bytes(4, "little")
    open(path, "wb").write(out)


def stm(path):
    x = 1
    lines = []
    for _ in range(700):
        x = (x * 69069 + 1) & 0xffffffff
        lines.append("%08x\n" % x)
    open(path, "w", newline="\n").write("".join(lines))


if __name__ == "__main__":
    {"vsrc": vsrc, "corpus": corpus, "arm": arm, "stm": stm}[sys.argv[1]](sys.argv[2])
