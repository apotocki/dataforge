#!/bin/bash
# Copyright (c) 2026 Alexander Pototskiy
# Distributed under the Boost Software License, Version 1.0 (LICENSE_1_0.txt or http://www.boost.org/LICENSE_1_0.txt)
#
# Makes the larger archives compared with unrar by compare.sh (Linux, RAR 7.20 for Linux as `rar`):
#   make_corpus.sh WORK     -> WORK/src (the files), WORK/arc (plain), WORK/earc (encrypted, password Secret)
# Then: compare.sh WORK/arc ''; compare.sh WORK/earc Secret (earc/utf.rar has the password of UTF_PW below)
set -e
here=$(cd "$(dirname "$0")" && pwd)
work=$1
[ -n "$work" ] || { echo "usage: $0 WORK"; exit 2; }
rm -rf "$work/src" "$work/arc" "$work/earc"
mkdir -p "$work/src" "$work/arc" "$work/earc"
python3 "$here/make_sources.py" corpus "$work/src"
ln -s sub/small.txt "$work/src/link.txt"
echo "the archive comment" > "$work/cmt.txt"
export TZ=UTC
UTF_PW=$(printf '\303\234ml\303\244ut\345\257\206\347\240\201')
cd "$work/src"
a=../arc
for m in 0 1 2 3 4 5; do rar a -r -idq -m$m $a/m$m.rar .; done
rar a -r -idq -s -m3 $a/solid.rar .
rar a -r -idq -s -m5 -htb $a/solid_b2.rar .
rar a -r -idq -m3 -md128k $a/d128k.rar .
rar a -r -idq -m5 -md256m -s $a/d256m.rar .
rar a -r -idq -m3 -mcD+ -mcE+ $a/filters.rar .
rar a -r -idq -m3 -ol -z../cmt.txt -ts+ -ow -htb $a/meta.rar .
rar a -r -idq -m3 -v400k $a/vol.rar .
rar a -r -idq -m3 -s -htb -v300k $a/svol.rar .
rar a -r -idq -m0 -v200k $a/v0.rar .
rar a -r -idq -m3 -sfx $a/sfx.rar . 2>/dev/null
# file versions (-ver)
cp $a/m3.rar $a/ver.rar
echo "changed" > text2.txt; rar a -r -idq -ver $a/ver.rar text2.txt
echo "changed again" > text2.txt; rar u -idq -ver $a/ver.rar text2.txt; rm text2.txt
e=../earc
rar a -r -idq -m3 -pSecret $e/p3.rar .
rar a -r -idq -m0 -pSecret $e/p0.rar .
rar a -r -idq -s -m5 -htb -pSecret $e/ps.rar .
rar a -r -idq -m3 -hpSecret $e/hp.rar .
rar a -r -idq -m3 -s -hpSecret -z../cmt.txt $e/hps.rar .
rar a -r -idq -m3 -pSecret -v400k $e/pv.rar .
rar a -r -idq -m0 -pSecret -v300k $e/pv0.rar .
rar a -r -idq -m3 -s -hpSecret -v350k $e/hpv.rar .
rar a -r -idq -m3 -p"$UTF_PW" $e/utf.rar text.txt
ls -l ../arc ../earc | head -80
