#!/bin/bash
# Copyright (c) 2026 Alexander Pototskiy
# Distributed under the Boost Software License, Version 1.0 (LICENSE_1_0.txt or http://www.boost.org/LICENSE_1_0.txt)
#
# Checks the sets of make_vectors_windows.sh (WORK/stm, copied to Linux): rx extracts them and the NTFS streams
# it saves (@<n>.STM_<stream>) equal the files they were made of; the CRC of each is checked by rx itself.
#   RX=path/to/rx check_stm.sh STM_DIR
rx=${RX:-./rx}
rx=$(cd "$(dirname "$rx")" && pwd)/$(basename "$rx")
cd "$1" || exit 2
bad=0
for a in st sf s0 sp shp ss; do
    rm -rf "o_$a" && mkdir "o_$a"
    printf '%s: ' "$a"
    RXPW=Secret "$rx" "o_$a" $(ls $a.part*.rar | sort -V) || { bad=$((bad + 1)); continue; }
    for f in o_$a/@*; do
        case $f in
        *_big) cmp "$f" s.txt || bad=$((bad + 1));;
        *_one) cmp "$f" s.txt || bad=$((bad + 1));;
        *_two) cmp "$f" s2.txt || bad=$((bad + 1));;
        esac
    done
    [ ! -f "o_$a/big.bin" ] || cmp "o_$a/big.bin" big.bin || bad=$((bad + 1))
    rm -rf "o_$a"
done
echo "bad: $bad"
exit $bad
