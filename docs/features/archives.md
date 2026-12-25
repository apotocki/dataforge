# Archives

DataForge reads ARJ and RAR archives and writes ARJ ones. No external library is needed.

## ARJ

`dataforge/compression/arj.hpp`

Reading (methods 0-4, self-extracting archives) as a stream of entry events,
writing (methods 0-4; headers patched in a seekable output or through `linearized`), and the raw
ARJ codec (`arj_codec`, both directions).

## RAR

`dataforge/compression/rar.hpp`

Reading as a stream of entry and service events. RAR 5.0 format: methods
0-5 with the delta, x86 and ARM filters, the RAR 7 algorithm for dictionaries over 4 GiB, solid, multi-volume and
self-extracting archives, encrypted entries and headers (AES-256 with a password), CRC32 and BLAKE2sp checked.
RAR 1.5-4.x format: the RAR 2.9 compression (LZ with the standard filters, PPMd), solid and multi-volume archives,
encrypted entries and headers (AES-128). Not read: the compression of RAR 1.5 and 2.0.
