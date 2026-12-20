#!/bin/bash
# Copyright (c) 2026 Alexander Pototskiy
# Distributed under the Boost Software License, Version 1.0 (LICENSE_1_0.txt or http://www.boost.org/LICENSE_1_0.txt)
#
# Archives of the RAR 1.5-4.x format (unpack version 2.9), compared with unrar by compare.sh:
#   RAR6=path/to/rar-6.x make_corpus4.sh WORK     -> WORK/arc4, WORK/earc4 (password Secret)
# RAR 7 cannot write this format: RAR6 is the `rar` of rarlinux-x64-624.tar.gz (unpacked, not installed).
# WORK/src is made by make_corpus.sh (or: make_sources.py corpus WORK/src; ln -s sub/small.txt WORK/src/link.txt).
set -e
work=$1
rar=${RAR6:?the rar 6.x binary}
[ -n "$work" ] || { echo "usage: RAR6=... $0 WORK"; exit 2; }
rm -rf "$work/arc4" "$work/earc4"
mkdir -p "$work/arc4" "$work/earc4"
echo "the archive comment" > "$work/cmt.txt"
export TZ=UTC
cd "$work/src"
a=../arc4
r() { "$rar" a -ma4 -r -idq "$@"; }
for m in 0 1 2 3 4 5; do r -m$m $a/m$m.rar .; done
r -s -m3 $a/solid.rar .
r -s -m5 $a/solid5.rar .
r -m3 -md64k $a/d64k.rar .
r -m5 -md4m -s $a/d4m.rar .
r -m3 -mcD+ $a/delta.rar .
r -m3 -mcE+ $a/x86.rar .
r -m3 -mcC+ $a/rgb.rar sub/rgb.raw text.txt
r -m3 -mc4a+ $a/audio.rar sub/audio.raw text.txt
r -m3 -mct+ $a/ppm.rar .
r -m5 -mc8:16t+ -s $a/ppm_s.rar .
r -m3 -mct $a/ppm_auto.rar .
r -m3 -ol -z../cmt.txt -ts+ -ow $a/meta.rar .
r -m3 -v400k $a/vol.rar .
r -m3 -s -v300k $a/svol.rar .
r -m0 -v200k $a/v0.rar .
r -m3 -mct+ -v300k $a/pvol.rar .
r -m3 -sfx $a/sfx.rar . 2>/dev/null || true
e=../earc4
r -m3 -pSecret $e/p3.rar .
r -m0 -pSecret $e/p0.rar .
r -s -m5 -pSecret $e/ps.rar .
r -m3 -mct+ -pSecret $e/pppm.rar .
r -m3 -hpSecret $e/hp.rar .
r -m3 -s -hpSecret -z../cmt.txt $e/hps.rar .
r -m3 -pSecret -v400k $e/pv.rar .
r -m3 -s -hpSecret -v350k $e/hpv.rar .
r -m3 -p"$(printf '\303\234ml\303\244ut\345\257\206\347\240\201')" $e/utf.rar text.txt
r -m3 -p'a password longer than thirty characters, to see' $e/long.rar text.txt
ls -l ../arc4 ../earc4 | head -90
