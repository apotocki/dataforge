#!/bin/bash
# Copyright (c) 2026 Alexander Pototskiy
# Distributed under the Boost Software License, Version 1.0 (LICENSE_1_0.txt or http://www.boost.org/LICENSE_1_0.txt)
#
# The archives that only RAR for Windows makes (Git bash on an NTFS volume):
#   make_vectors_windows.sh RAR_EXE WORK
# RAR_EXE: Rar.exe of WinRAR 7.20 (the console version; it can be taken out of winrar-x64-720.exe with unrar,
# no installation needed; the trial is enough). Writes WORK/vec/stm.part1-4.rar of the tests (an NTFS stream
# split between four volumes) and, into WORK/stm, the larger sets checked with check_stm.sh.
set -e
rar=$1; work=$2
[ -n "$work" ] || { echo "usage: $0 RAR_EXE WORK"; exit 2; }
mkdir -p "$work/vec" "$work/u" "$work/stm"
cd "$work/u"
rm -f ./*.rar
# = make_sources.py stm (awk computes in double: exact with this multiplier)
awk 'BEGIN{x=1; for(i=0;i<700;i++){x=(x*69069+1)%4294967296; printf "%08x\n", x}}' > st.txt
printf 'stream host\n' > host.txt
cmd //c 'type st.txt > host.txt:data'
"$rar" a -idq -os -m3 -v1k stm.rar host.txt
cp stm.part*.rar ../vec/
# larger sets: a file and its streams split in many ways (checked by check_stm.sh on Linux)
cd "$work/stm"
rm -f ./*.rar
awk 'BEGIN{x=1; for(i=0;i<13490;i++){x=(x*69069+1)%4294967296; printf "%08x\n", x}}' > s.txt
head -c 30000 s.txt > s2.txt
awk 'BEGIN{x=7; for(i=0;i<3000;i++){x=(x*69069+1)%4294967296; printf "%08x", x}}' > big.bin
echo hello > f.txt; echo x > g.txt
cmd //c 'type s.txt > f.txt:big'
cmd //c 'type s.txt > big.bin:one'
cmd //c 'type s2.txt > f.txt:two'
"$rar" a -idq -os -m3 -v20k st.rar f.txt
"$rar" a -idq -os -m3 -v20k sf.rar big.bin f.txt g.txt
"$rar" a -idq -os -m0 -v20k s0.rar f.txt big.bin
"$rar" a -idq -os -m3 -v20k -pSecret sp.rar big.bin f.txt
"$rar" a -idq -os -m3 -v20k -hpSecret shp.rar f.txt big.bin g.txt
"$rar" a -idq -os -m3 -s -v20k ss.rar big.bin f.txt g.txt
ls -l "$work/vec"/stm.part*.rar ./*.rar
