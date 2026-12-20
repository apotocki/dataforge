The check harness of the RAR reader (compression/rar.hpp)
=========================================================

The unit tests (tests/test_rar.cpp) read the small archives of tests/test_rar_vectors.inc and need nothing else.
The scripts here make those archives again and run the heavier checks that were done when the reader was
written: the comparison with unrar on larger archives, damaged archives under the sanitizers, the RAR 7
large-dictionary algorithm on multi-GB files, NTFS streams split between volumes.

The archives are made with RARLAB's tools, which are proprietary (trial versions are enough) and so not on CI:
  Linux:   rar 7.20 and unrar 7.20 (rarlinux-x64-720.tar.gz), bsdtar (libarchive, a second reader), python3, g++
  Windows: Rar.exe 7.20 (take it out of winrar-x64-720.exe with `unrar e winrar-x64-720.exe Rar.exe`; no
           installation), Git bash on an NTFS volume
RAR 7 cannot write RAR 4 archives (-ma4 is gone): those need rar 6.x.

Files
  make_sources.py          the source files of the vectors and of the corpus (deterministic)
  make_vectors.sh          the archives of the test vectors (Linux)        -> WORK/vec
  make_vectors_windows.sh  the split NTFS stream vectors and sets (Windows) -> WORK/vec, WORK/stm
  mkarm.py                 writes RAR 5 archives by itself: the ARM filter (rar never chooses it) and the
                           algorithm version 1 in small archives
  vectors_to_inc.py        WORK/vec -> tests/test_rar_vectors.inc (round trip: it rewrites the file unchanged)
  rx.cpp                   an extractor on the reader, for the scripts below
  make_corpus.sh           larger archives: methods 0-5, solid, dictionaries, filters, metadata, versions,
                           volumes, SFX; encrypted ones (-p, -hp, volumes, a UTF-8 password)
  compare.sh               rx against `unrar x` on every archive (set of volumes) of a directory
  check_stm.sh             the split NTFS stream sets of make_vectors_windows.sh
  check_v1.sh              the RAR 7 algorithm on 4.5 and 6.7 GB files (heavy: 30 GB of disk, 14 GB of RAM)
  fuzz.py                  damaged archives: errors only, no sanitizer report
  dump_tables.py           prints the Huffman tables of the first block (how the 80-slot table was found)

A whole run (Linux; W a work directory, D the dataforge checkout):
  g++ -std=c++20 -O1 -g -fsanitize=address,undefined -I$D/include $D/tools/rar/rx.cpp -o $W/rx
  g++ -std=c++20 -O2 -I$D/include $D/tools/rar/rx.cpp -o $W/rx-o2
  $D/tools/rar/make_vectors.sh $W            # unrar must accept them all
  $D/tools/rar/make_corpus.sh $W
  RX=$W/rx $D/tools/rar/compare.sh $W/arc
  RX=$W/rx $D/tools/rar/compare.sh $W/earc Secret
  RX=$W/rx $D/tools/rar/compare.sh $W/vec Secret
  RX=$W/rx $D/tools/rar/check_stm.sh $W/stm           # after make_vectors_windows.sh, WORK/stm copied over
  RX=$W/rx-o2 $D/tools/rar/check_v1.sh $W/v1
  cd $W && RXPW=Secret python3 $D/tools/rar/fuzz.py $W/rx 4000 1 vec/basic.rar vec/solid_b2.rar \
      vec/filters.rar vec/meta.rar vec/vol.part1.rar,vec/vol.part2.rar vec/enc_p.rar vec/enc_hp.rar \
      vec/enc_vol.part1.rar,vec/enc_vol.part2.rar vec/arm.rar vec/arm_v1.rar \
      vec/stm.part1.rar,vec/stm.part2.rar,vec/stm.part3.rar,vec/stm.part4.rar
make_vectors.sh with RAR 7.20 gives the bytes of the repository again, except for the encrypted archives (random
salts and IVs), meta.rar (-ts+ keeps the access time) and stm.part1.rar (the time of host.txt). With a newer RAR the bytes may differ more: after
vectors_to_inc.py, the expectations of test_rar.cpp that depend on the bytes may need a look.

Found with these tools (also in TODO.md): rar never applies the ARM filter; unrar misreads blocks without the
table flag (rar writes the tables in every block); rar writes the version 1 algorithm only when the dictionary
stays over 4 GiB after it is reduced to the size of the data; unrar refuses dictionaries over 4 GiB without
-mdx; bsdtar reads version 1 as version 0 (wrongly); with -hp the comment is padded to the AES block.
