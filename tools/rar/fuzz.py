# Copyright (c) 2026 Alexander Pototskiy
# Distributed under the Boost Software License, Version 1.0 (LICENSE_1_0.txt or http://www.boost.org/LICENSE_1_0.txt)
#
# Damages archives at random and runs rx (built with ASan / UBSan) on them: only errors may come out, never a
# sanitizer report, a crash or a hang.
#   python3 fuzz.py RX ITERATIONS SEED SET [SET ...]      SET: a file, or volumes joined with commas
#   env RXPW: the password given to rx
# Damage: bit flips, truncation, copied 8-byte runs, shuffled volumes. The sanitizer reports are kept in
# fuzz-crash<n>.txt with the damaged volumes (fuzz-crash<n>_<v>.rar). Prints the counts of the outcomes.
import os, random, shutil, subprocess, sys, tempfile


def main():
    rx, iterations, seed = os.path.abspath(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3])
    sets = [s.split(",") for s in sys.argv[4:]]
    data = [[open(f, "rb").read() for f in s] for s in sets]
    rnd = random.Random(seed)
    tmp = tempfile.mkdtemp()
    outcomes, crashes = {}, 0
    for _ in range(iterations):
        vols = [bytearray(v) for v in rnd.choice(data)]
        for _ in range(rnd.choice([1, 1, 2, 5])):
            v = rnd.choice(vols)
            if not v: continue
            op = rnd.random()
            if op < 0.6:
                v[rnd.randrange(len(v))] ^= 1 << rnd.randrange(8)
            elif op < 0.8:
                del v[rnd.randrange(len(v)):]
            else:
                i, j = rnd.randrange(len(v)), rnd.randrange(len(v))
                v[i:i + 8] = v[j:j + 8]
        if len(vols) > 1 and rnd.random() < 0.2: rnd.shuffle(vols)
        names = []
        for n, v in enumerate(vols):
            p = os.path.join(tmp, "f%d.rar" % n)
            open(p, "wb").write(v)
            names.append(p)
        out_dir = os.path.join(tmp, "o")
        os.makedirs(out_dir, exist_ok=True)
        try:
            r = subprocess.run([rx, out_dir] + names, capture_output=True, timeout=120)
            out = (r.stdout + r.stderr).decode(errors="replace")
            code = r.returncode
        except subprocess.TimeoutExpired:
            out, code = "TIMEOUT", -1
        shutil.rmtree(out_dir, ignore_errors=True)
        if "Sanitizer" in out or "runtime error" in out or code not in (0, 1):
            crashes += 1
            open("fuzz-crash%d.txt" % crashes, "w").write(out[-5000:])
            for n, v in enumerate(vols): open("fuzz-crash%d_%d.rar" % (crashes, n), "wb").write(v)
            key = "CRASH"
        else:
            key = "ok" if code == 0 else (out.strip().splitlines() or ["?"])[-1][:80]
        outcomes[key] = outcomes.get(key, 0) + 1
    shutil.rmtree(tmp, ignore_errors=True)
    print("crashes", crashes)
    for k, v in sorted(outcomes.items(), key=lambda x: -x[1]): print("%6d %s" % (v, k))
    sys.exit(1 if crashes else 0)


if __name__ == "__main__":
    main()
