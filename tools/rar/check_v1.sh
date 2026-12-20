#!/bin/bash
# Copyright (c) 2026 Alexander Pototskiy
# Distributed under the Boost Software License, Version 1.0 (LICENSE_1_0.txt or http://www.boost.org/LICENSE_1_0.txt)
#
# The heavy check of the algorithm version 1 of RAR 7 (dictionaries over 4 GiB): RAR writes it only when the
# dictionary stays over 4 GiB after it is reduced to the size of the data, so the files are of 4.5 and 6.7 GB.
#   RX=path/to/rx check_v1.sh WORK      (rx built with -O2; about 30 GB of disk, 14 GB of memory, ~10 min)
# Checks: -m1 -md5g of 4.5 GB, -m3 -md6g of 6.7 GB (matches 5.5 GB back), a solid -m5 set with x86 code;
# rx's output is compared with the sources and with `unrar x -mdx8g`. The files are deleted at the end.
set -e
rx=${RX:-./rx}
rx=$(cd "$(dirname "$rx")" && pwd)/$(basename "$rx")
work=$1
[ -n "$work" ] || { echo "usage: $0 WORK"; exit 2; }
mkdir -p "$work" && cd "$work"
# 1.2 GB of varied content (the files of /usr), random data between its copies
find /usr/lib /usr/share -type f -size +20k 2>/dev/null | head -100000 | xargs cat 2>/dev/null | head -c 1200000000 > A || true
head -c 300000000 /dev/urandom > R1
head -c 300000000 /dev/urandom > R2
cat A R1 A R2 A R1 > big45
head -c 4300000000 /dev/urandom > R3
cat A R3 A > big67
rm -f R1 R2 R3 A
mkdir -p small && cp /usr/bin/ls /usr/bin/bash small/
rm -f b45.rar b67.rar s45.rar
rar a -idq -m1 -md5g b45.rar big45
rar a -idq -m3 -md6g b67.rar big67
rar a -idq -m5 -s -md4800m s45.rar big45 small
for a in b45 b67 s45; do
    unrar lt "$a.rar" | grep -m1 'Compression'   # RAR 5.0(v70): the version 1
done
check() {
    rm -rf o r && mkdir o r
    "$rx" o "$1.rar" > /dev/null
    (cd r && unrar x -inul -mdx8g "../$1.rar")
    diff -r o r && echo "ok $1 (= unrar)"
}
check b45 && cmp big45 o/big45 && echo "ok b45 (= source)"
check b67 && cmp big67 o/big67 && echo "ok b67 (= source)"
check s45
rm -rf o r big45 big67 b45.rar b67.rar s45.rar small
