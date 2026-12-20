#!/bin/bash
# Copyright (c) 2026 Alexander Pototskiy
# Distributed under the Boost Software License, Version 1.0 (LICENSE_1_0.txt or http://www.boost.org/LICENSE_1_0.txt)
#
# Makes the archives of tests/test_rar_vectors.inc into WORK/vec (Linux, RAR 7.20 for Linux as `rar`), and
# with RAR6=<rar 6.x> those of tests/test_rar4_vectors.inc (r4_*.rar):
#   [RAR6=path/to/rar-6.x] make_vectors.sh WORK
# The archives made by RAR differ from those of the repository in the encrypted ones (random salts and IVs)
# and with another RAR version; the tests check the content, so new archives need only the expectations
# that depend on the bytes (sizes, CRC of the packed data) looked at. The stm.part*.rar set comes from
# make_vectors_windows.sh (RAR for Windows). Then: vectors_to_inc.py WORK/vec > tests/test_rar_vectors.inc
set -e
here=$(cd "$(dirname "$0")" && pwd)
work=$1
[ -n "$work" ] || { echo "usage: $0 WORK"; exit 2; }
rm -rf "$work/vsrc" "$work/vec"
mkdir -p "$work/vsrc" "$work/vec"
python3 "$here/make_sources.py" vsrc "$work/vsrc"
echo "a comment of the test archive" > "$work/vcmt.txt"
ln -s sub/small.txt "$work/vsrc/link.txt"
find "$work/vsrc" -exec touch -h -d '2020-05-17 13:45:30 UTC' {} +
export TZ=UTC
cd "$work/vsrc"
v=../vec
rar a -r -idq -m3 $v/basic.rar text.txt empty.txt sub/small.txt
rar a -r -idq -m0 $v/stored.rar empty.txt sub
rar a -r -idq -s -m5 -htb $v/solid_b2.rar text.txt text2.txt
rar a -r -idq -m3 -mcD+ -mcE+ $v/filters.rar prog.x64 sub/rgb.raw
rar a -idq -m3 -ol -z../vcmt.txt -ts+ -ow -htb $v/meta.rar link.txt sub/small.txt
rar a -r -idq -m3 -s -v5k $v/vol.rar text.txt prog.x64
rar a -idq -m3 -pSecret $v/enc_p.rar text.txt sub/small.txt
rar a -idq -s -m5 -htb -hpSecret -z../vcmt.txt $v/enc_hp.rar text.txt text2.txt
rar a -idq -m3 -pSecret -v5k $v/enc_vol.rar text.txt prog.x64
rar a -idq -m3 -p"$(printf 'p\303\244ssw\303\266rd\345\257\206\347\240\201')" $v/enc_utf.rar sub/small.txt
# RAR never chooses the ARM filter: these two are written by mkarm.py
python3 "$here/make_sources.py" arm ../arm.bin
python3 "$here/mkarm.py" ../arm.bin $v/arm.rar -b 2000 0:1000 1503:1700 4000:2000
python3 "$here/mkarm.py" ../arm.bin $v/arm_v1.rar -v1 -b 2000 0:1000 1503:1700 4000:2000
# RAR 4 (the format of RAR 1.5-4.x, RAR 2.9 compression): needs rar 6.x as RAR6, RAR 7 cannot write it
if [ -n "$RAR6" ]; then
    r4() { "$RAR6" a -ma4 -idq "$@"; }
    r4 -m3 $v/r4_basic.rar text.txt empty.txt sub/small.txt
    r4 -r -m0 -x'*.raw' $v/r4_stored.rar empty.txt sub
    r4 -s -m5 $v/r4_solid.rar text.txt text2.txt
    r4 -m3 -mcE+ $v/r4_x86.rar prog.x64
    r4 -m3 -mcC+ $v/r4_rgb.rar sub/rgb.raw
    r4 -m3 -mc4a+ $v/r4_audio.rar audio.raw
    r4 -m3 -mc3d+ $v/r4_delta.rar sub/rgb.raw
    r4 -m3 -mct+ $v/r4_ppm.rar text.txt
    r4 -s -m3 -mc8:1t+ $v/r4_ppm_solid.rar text.txt text2.txt
    r4 -m3 -ol -z../vcmt.txt -ts+ $v/r4_meta.rar link.txt sub/small.txt "$(printf '\303\274n\303\257\346\226\207.txt')"
    r4 -m3 -s -v5k $v/r4_vol.rar text.txt prog.x64
    r4 -m3 -pSecret $v/r4_enc_p.rar text.txt sub/small.txt
    r4 -m3 -hpSecret -z../vcmt.txt $v/r4_enc_hp.rar text.txt
    r4 -m3 -p'a password longer than thirty characters, to see' $v/r4_enc_long.rar sub/small.txt
fi
cd ..
ls -l vec
# the checks: unrar must accept them all (the ARM ones are not RAR's own: unrar is the reference)
for a in vec/*.rar; do
    case $a in *.part[2-9].rar) continue;; esac
    pw=-
    case $a in
    */enc_utf*) pw=$(printf 'p\303\244ssw\303\266rd\345\257\206\347\240\201');;
    */r4_enc_long*) pw='a password longer than thirty characters, to see';;
    */enc_*|*/r4_enc_*) pw=Secret;;
    esac
    unrar t -idq -p"$pw" "$a" && echo "unrar ok: $a"
done
