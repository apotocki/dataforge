#!/bin/bash
# Copyright (c) 2026 Alexander Pototskiy
# Distributed under the Boost Software License, Version 1.0 (LICENSE_1_0.txt or http://www.boost.org/LICENSE_1_0.txt)
#
# Extracts every archive (every set of volumes) of DIR with rx and with `unrar x` and compares the trees:
#   RX=path/to/rx compare.sh DIR [PASSWORD]
# Symbolic links are left out of the comparison, and so is the service data rx saves (@*).
# Exit status: the number of the sets that failed.
dir=$1; pw=$2
rx=${RX:-./rx}
rx=$(cd "$(dirname "$rx")" && pwd)/$(basename "$rx")
cd "$dir" || exit 2
tmp=$(mktemp -d)
bad=0; n=0
for a in $(ls | grep -E '\.(rar|sfx|exe)$' | grep -v -E '\.part0*([2-9]|[1-9][0-9]+)\.rar$'); do
    base=$(echo "$a" | sed -E 's/\.part0*1\.rar$//')
    if [ "$base" != "$a" ]; then vols=$(ls "$base".part*.rar | sort -V); else vols=$a; fi
    p=$pw
    case $a in
    utf*) p=$(printf '\303\234ml\303\244ut\345\257\206\347\240\201');;        # make_corpus.sh
    enc_utf*) p=$(printf 'p\303\244ssw\303\266rd\345\257\206\347\240\201');;  # make_vectors.sh
    *long*) p='a password longer than thirty characters, to see';;                 # make_corpus4.sh
    esac
    rm -rf "$tmp/r1" "$tmp/r2"; mkdir "$tmp/r1" "$tmp/r2"
    if ! RXPW="$p" "$rx" "$tmp/r1" $vols > "$tmp/log" 2>&1; then
        echo "FAIL $a: $(tail -1 "$tmp/log")"; bad=$((bad + 1)); continue
    fi
    (cd "$tmp/r2" && unrar x -inul -mdx64g -p"${p:--}" "$OLDPWD/$a")
    find "$tmp/r1" "$tmp/r2" -type l -delete; rm -f "$tmp/r1"/@*
    if diff -r "$tmp/r1" "$tmp/r2" > /dev/null; then echo "ok   $a"; else echo "DIFF $a"; bad=$((bad + 1)); fi
    n=$((n + 1))
done
rm -rf "$tmp"
echo "$dir: $n sets, $bad bad"
exit $bad
