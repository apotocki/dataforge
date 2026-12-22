# Encryption

DataForge has block ciphers with their modes of operation, stream ciphers, authenticated
encryption (AEAD) and a few related primitives (MACs, key derivation). They are quarks: they go
into a pipeline like any other conversion and work with both the push and the pull iterators.

```cpp
#include "dataforge/ciphers/aes.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;

std::string hex;
(quark_push_iterator{ int8 | aes(128, key, gcm(iv, aad)) / int8 | base16l, std::back_inserter(hex) }
    << plaintext).finish();                       // ciphertext || 16-byte tag, as hex

std::vector<unsigned char> back;
(quark_push_iterator{ base16l | int8 / aes(128, key, gcm(iv, aad)) | int8, std::back_inserter(back) }
    << hex).finish();                             // throws "authentication failed" on a wrong tag
```

Each cipher has its own header in `dataforge/ciphers/`; `modes.hpp` (the mode objects) comes
with every block cipher header.

!!! warning "Functionality, not hardening"
    The ciphers are written for correctness and checked against the published test vectors.
    They are not hardened against timing and other side-channel attacks: most block ciphers
    (AES, Kuznyechik, Camellia, ARIA, SEED, SM4, Twofish, Blowfish, belt) and the GCM
    multiplication (GHASH) look up tables indexed by secret data, and keys and intermediate
    values are not wiped from memory. They suit tools where the user encrypts and decrypts
    their own data; for production encryption use a specialized, hardened library.

---

## Conventions

### Direction

The `/` operator puts the cipher quark in the direction of the conversion:

| Pipeline | Operation |
|---|---|
| `int8 \| cipher / int8` | encryption: bytes in, cipher, bytes out |
| `int8 / cipher \| int8` | decryption |
| `cipher \| int8` | decryption, at the start of a chain |

For stream ciphers both directions xor the keystream with the input, so the result is the same;
the direction still matters for the one-message rule below.

### Keys, IVs, nonces and AAD are referenced by the quark, copied by the converter

The quark keeps spans of the key, IV, nonce, associated data (and the salt and info of the KDFs).
The buffers must outlive the quark until the converter is built from it: a push or pull iterator,
or a converter inside a type-erased wrapper. The converter copies what it uses later (expanded keys,
cipher states, the nonce and the AAD of the whole-message modes), so after that the buffers can go
(`tests/test_param_lifetime.cpp` checks it). Do not pass temporaries to a quark factory:

```cpp
auto q = aes(128, std::vector<unsigned char>(16), cbc(iv));   // wrong: the key is a temporary
```

### Errors

With the default error handler (`throw_error_handler`):

- wrong parameters (a key, IV or nonce of a wrong size, an unsupported tag size, ...) throw
  `std::invalid_argument` when the converter is created, that is when the iterator is constructed;
- errors in the data ("authentication failed", "wrong padding", "insufficient input data", ...)
  throw `std::runtime_error` from `push`, `finish` or the pull iterator.

The messages start with the name of the algorithm or mode, e.g. `"GCM: wrong tag size"`,
`"chacha20: wrong nonce size, 12 or 8 bytes expected"`; see [Error messages](#error-messages).

### One encrypter, one message

An encrypter that uses an IV or a nonce (the AEAD modes and the stream ciphers) encrypts one
message. After `finish()` (or `reset()` once output has been produced) it reports an error such
as `"GCM: IV reuse, ..."` or `"chacha20: nonce reuse, ..."` instead of encrypting again with the
same keystream. Create a new quark with a fresh IV for the next message. Decrypters can be
reused: after `finish()` they start over.

The classic block modes (CBC, CTR, ...) do not have this lock, nor do SIV and GCM-SIV: they are
nonce misuse resistant (see below).

---

## Block ciphers

| Quark | Header | Block | Key | Modes | Standard |
|---|---|---|---|---|---|
| `aes(block_bits, key, mode)` | `aes.hpp` | 16 bytes (Rijndael: 16, 24 or 32) | 16, 24, 32 bytes | classic, GCM, XTS, CCM, KW, KWP, OCB, EAX, SIV, GCM-SIV | FIPS 197 |
| `belt(key, mode)` | `belt.hpp` | 16 bytes | 16, 24, 32 bytes | classic, GCM, belt modes | STB 34.101.31 |
| `kuznyechik(key, mode)` | `kuznyechik.hpp` | 16 bytes | 32 bytes | classic, GCM, MGM, XTS, CTR-ACPKM, CCM, KW, KWP, OCB, EAX, SIV | GOST R 34.12-2015, RFC 7801 |
| `camellia(key, mode)` | `camellia.hpp` | 16 bytes | 16, 24, 32 bytes | classic, GCM, XTS, CCM, KW, KWP, OCB, EAX, SIV | RFC 3713, ISO/IEC 18033-3 |
| `aria(key, mode)` | `aria.hpp` | 16 bytes | 16, 24, 32 bytes | classic, GCM, XTS, CCM, KW, KWP, OCB, EAX, SIV | KS X 1213, RFC 5794 |
| `seed(key, mode)` | `seed.hpp` | 16 bytes | 16 bytes | classic, GCM, XTS, CCM, KW, KWP, OCB, EAX, SIV | KS X 1213-1, RFC 4269 |
| `twofish(key, mode)` | `twofish.hpp` | 16 bytes | 1 to 32 bytes (padded with zeros to 16, 24 or 32) | classic, GCM, XTS, CCM, KW, KWP, OCB, EAX, SIV | Twofish (AES finalist) |
| `serpent(key, mode)` | `serpent.hpp` | 16 bytes | 0 to 32 bytes (padded with 0x01 and zeros) | classic, GCM, XTS, CCM, KW, KWP, OCB, EAX, SIV | Serpent (AES finalist), NESSIE byte order |
| `sm4(key, mode)` | `sm4.hpp` | 16 bytes | 16 bytes | classic, GCM, XTS, CCM, KW, KWP, OCB, EAX, SIV | GB/T 32907-2016, RFC 8998 (SM4-GCM) |
| `lea(key, mode)` | `lea.hpp` | 16 bytes | 16, 24, 32 bytes | classic, GCM, XTS, CCM, KW, KWP, OCB, EAX, SIV | KS X 3246, ISO/IEC 29192-2 |
| `kalyna(block_bits, key, mode)` | `kalyna.hpp` | 16, 32 or 64 bytes | the block or twice it (512-bit block: 64 bytes) | classic; GCM, XTS, CCM, KW, KWP, OCB, EAX, SIV with `kalyna(128, ...)`; the DSTU 7624 modes with every block size | DSTU 7624:2014 |
| `speck128(key, mode)`, `simon128(key, mode)` | `speck.hpp`, `simon.hpp` | 16 bytes | 16, 24, 32 bytes | classic, GCM, XTS, CCM, KW, KWP, OCB, EAX, SIV | SIMON and SPECK (2013), ISO/IEC 29167-21/22 |
| `speck64(key, mode)`, `simon64(key, mode)` | `speck.hpp`, `simon.hpp` | 8 bytes | 12, 16 bytes | classic, EAX | SIMON and SPECK (2013) |
| `speck96(key, mode)`, `simon96(key, mode)` | `speck.hpp`, `simon.hpp` | 12 bytes | 12, 18 bytes | classic | SIMON and SPECK (2013) |
| `speck48(key, mode)`, `simon48(key, mode)` | `speck.hpp`, `simon.hpp` | 6 bytes | 9, 12 bytes | classic | SIMON and SPECK (2013) |
| `speck32(key, mode)`, `simon32(key, mode)` | `speck.hpp`, `simon.hpp` | 4 bytes | 8 bytes | classic | SIMON and SPECK (2013) |
| `hight(key, mode)` | `hight.hpp` | 8 bytes | 16 bytes | classic, EAX | TTAS.KO-12.0040/R1, ISO/IEC 18033-3 |
| `magma(key, mode, sbox)` | `magma.hpp` | 8 bytes | 32 bytes | classic, MGM, CTR-ACPKM, EAX; GOST 28147-89 (`magma_qrk<std::endian::little>`): also CNT and CFB with the key meshing | GOST R 34.12-2015, RFC 8891; GOST 28147-89, RFC 4357 |
| `rc6<W>(rounds, key, mode)` | `rc6.hpp` | 4W bits | any | classic, EAX, GCM for `rc6<32>` | RC6 |
| `rc5<W>(rounds, key, mode)` | `rc5.hpp` | 2W bits | any | classic, EAX (64 and 128-bit blocks), GCM for `rc5<64>` | RC5 |
| `cast5(key, mode)` | `cast5.hpp` | 8 bytes | 5 to 16 bytes (12 rounds up to 10 bytes) | classic, EAX | CAST-128, RFC 2144 |
| `idea(key, mode)` | `idea.hpp` | 8 bytes | 16 bytes | classic, EAX | IDEA, ISO/IEC 18033-3 |
| `blowfish(cm, key, mode)` | `blowfish.hpp` | 8 bytes | up to 56 bytes | classic, EAX | Blowfish |
| `des(levels, key, mode, ed)` | `des.hpp` | 8 bytes | 8 bytes per level | classic, EAX | FIPS 46-3 |
| `rc2(key, mode)` | `rc2.hpp` | 8 bytes | up to 128 bytes | classic, EAX | RFC 2268 |
| `noekeon(key, mode)` | `noekeon.hpp` | 16 bytes | 16 bytes | classic, GCM, XTS, CCM, KW, KWP, OCB, EAX, SIV | NOEKEON (NESSIE), indirect key |
| `mars(key, mode)` | `mars.hpp` | 16 bytes | 16 to 56 bytes in steps of 4 | classic, GCM, XTS, CCM, KW, KWP, OCB, EAX, SIV | MARS (AES finalist, 1999 key schedule) |
| `shacal2(key, mode)` | `shacal2.hpp` | 32 bytes | 16 to 64 bytes in steps of 4 | classic | SHACAL-2 (NESSIE) |
| `threefish256/512/1024(key[, tweak], mode)` | `threefish.hpp` | 32, 64, 128 bytes | the block | classic | Threefish (Skein 1.3) |
| `desx(key, mode)` | `desx.hpp` | 8 bytes | 24 bytes (K, K1, K2) | classic, EAX | DESX (RSA, OpenSSL desx-cbc) |
| `tea(key, mode, cycles = 32)`, `xtea(...)` | `tea.hpp` | 8 bytes | 16 bytes | classic, EAX | TEA, XTEA |
| `skipjack(key, mode)` | `skipjack.hpp` | 8 bytes | 10 bytes | classic, EAX | SKIPJACK (FIPS 185) |
| `safer_k(key, mode, rounds = 0)`, `safer_sk(...)` | `safer.hpp` | 8 bytes | 8 or 16 bytes | classic, EAX | SAFER K-64/128, SK-64/128 |

Notes:

- **aes**: the first argument is the *block* size in bits; `aes(128, ...)` is AES, 192 and 256
  give the larger Rijndael blocks (classic modes only). The key size comes from the key.
- **magma**: big-endian by default (GOST R 34.12-2015, GOST R 34.13-2015 examples). GOST 28147-89
  is `magma_qrk<std::endian::little>{ key, ecb(padding_type::none), magma_sbox_CryptoPro_A }`: the
  block as two little-endian words N1 (bytes 0..3), N2 (bytes 4..7), the output N2 || N1, the key words
  little-endian, as Botan, gost-engine and Crypto++ (checked with Botan's vectors); every block mode
  over it follows. The S-box is a parameter, the rows K1 to K8: `magma_default_sbox`
  (id-tc26-gost-28147-param-Z), `magma_sbox_CryptoPro_A` ... `_D` (id-Gost28147-89-CryptoPro-A..D-ParamSet),
  `magma_sbox_gost28147_test` (id-Gost28147-89-TestParamSet), `magma_sbox_test` and
  `magma_sbox_cental_bank_rf` (the same table: id-GostR3411-94-TestParamSet, the Bank of Russia's),
  `magma_sbox_informational` (id-GostR3411-94-CryptoProParamSet). The gamma modes of GOST 28147-89 with
  the CryptoPro key meshing and its MAC: see [GOST 28147-89 modes](#gost-28147-89-modes-cnt-cfb-key-meshing).
- **rc5 / rc6**: `W` is the word size, 16, 32 or 64 bits; RC5-32/12 is `rc5<32>(12, key, mode)`,
  RC6 is `rc6<32>(20, key, mode)`.
- **blowfish**: `cm = false` is the standard (big-endian) Blowfish; `cm = true` reads the
  32-bit halves little-endian (compatibility mode).
- **des**: `levels` 1 is DES, 2 and 3 are Triple DES with 2 or 3 keys (the key is 8, 16 or 24
  bytes; with 2 keys the first one is used again as the third). `ed = true` (default) is
  encrypt-decrypt-encrypt, `false` encrypt-encrypt-encrypt.
- **kalyna**: as `aes`, the first argument is the block size in bits (128, 256 or 512).
- **simon / speck**: the byte order of the reference implementation and Crypto++ (little-endian
  words, `(y, x)`; the 24 and 48-bit words take 3 and 6 bytes); the paper prints the words most
  significant first, so its vectors read reversed. All ten sizes of the paper; the 32, 48 and 96-bit
  blocks have the classic modes only (with a 32-bit block CTR repeats after 2^32 blocks, 16 GiB).
- **lea, hight, kalyna, simon, speck**: table lookups indexed by the data (Kalyna) or none (the ARX
  designs); no hardware acceleration.
- **rc2**: the effective key length is the key size in bits; `rc2_qrk(key, bits, mode)` sets it.
- **The legacy ciphers** (NOEKEON, MARS, SHACAL-2, Threefish, DESX, TEA, XTEA, SKIPJACK, SAFER) are
  here to read and write old data; do not choose them for new designs.
  - **desx**: the 24-byte key is the DES key, then the pre-whitening K1, then the post-whitening K2
    (OpenSSL desx-cbc); Crypto++ DES_XEX3 takes K1, the DES key, K2.
  - **tea / xtea**: big-endian words (Crypto++, Botan); `cycles` counts pairs of Feistel rounds.
  - **skipjack**: the byte order of the specification; Crypto++ reverses the bytes of the key and of
    each block.
  - **safer_k / safer_sk**: at most 13 rounds; `rounds = 0` gives 6 (K-64), 8 (SK-64) or 10 (16-byte keys).
  - **noekeon**: the indirect-key mode (NESSIE, Botan): the working key is the key encrypted under zero.
  - **threefish**: the tweak is 16 bytes, zero when omitted; words little-endian.
- **belt** uses its own CTR (the counter starts from the encrypted IV and is little-endian) and
  the standard handling of an incomplete last block in ECB and CBC (below).

Every block cipher quark also has the older positional form, which stays for compatibility:

```cpp
aes(128, key, cipher_mode_type::CBC, iv, padding_type::pkcs)   // same as aes(128, key, cbc(iv, padding_type::pkcs))
```

---

## Modes of operation

The mode is a value passed to the cipher quark. Its type is part of the quark type, so the
converter is chosen at compile time and a cipher that does not support a mode does not compile
with it (a `static_assert` lists the supported modes).

### Classic modes

| Factory | IV | Default padding |
|---|---|---|
| `ecb(pt)` | none | `zero` |
| `cbc(iv, pt)` | one block | `zero` |
| `pcbc(iv, pt)` | one block | `zero` |
| `cfb(iv, pt)` | one block | `none` |
| `cfb8(iv)`, `cfb1(iv)` | one block | no padding |
| `ofb(iv, pt)` | one block | `none` |
| `ctr(iv, pt)` | one block, the initial counter | `none` |

A shorter IV is padded with zero bytes. The CTR counter is the whole block taken as a big-endian
number (as in NIST SP 800-38A and GOST R 34.13-2015), except for belt.

`cfb8` and `cfb1` are CFB with 8-bit and 1-bit segments (NIST SP 800-38A; OpenSSL `*-cfb8`,
`*-cfb1`): one call of the cipher per byte or per bit, so they are 16 and 128 times slower than
`cfb`. CFB-1 takes the bits of a byte from the most significant one, as OpenSSL does; the input and
output are whole bytes.

Padding (`padding_type`):

- `zero`: the last block is filled with zero bytes; decryption does not remove them. In CFB, OFB and CTR
  decryption takes data of any length, as with `none`; in the other modes an incomplete last block is an
  error (`"insufficient input data"`).
- `pkcs`: PKCS#7 (RFC 5652): n bytes of value n.
- `iso7816`: ISO/IEC 7816-4, the same as ISO/IEC 9797-1 method 2 and GOST R 34.13-2015
  procedure 2: the byte 0x80, then zeros.
- `ansi_x923`: ANSI X9.23: zeros, then the length of the padding in the last byte.
- `iso10126`: ISO 10126: random bytes, then the length of the padding in the last byte. The
  ciphertext differs from run to run; decryption checks only the length.
- `none`: in CFB, OFB and CTR the output has the length of the input. In ECB and CBC an
  incomplete last block is handled by ciphertext stealing: the ciphertext has the length of the
  plaintext, which must be at least one block long. In CBC this is the same as `cs2`.
- `cs1`, `cs2`, `cs3`: CBC with ciphertext stealing, the three variants of the NIST SP 800-38A
  addendum (OpenSSL `AES-128-CBC-CTS` with `CTS_MODE` CS1, CS2, CS3), CBC only. The ciphertext has
  the length of the plaintext, at least one block. CS1 keeps the order of the blocks (the partial
  one is next to last); CS2 swaps the last two blocks when the last one is partial; CS3 always swaps
  them, and is the variant of Kerberos (RFC 3962).

`pkcs`, `iso7816`, `ansi_x923` and `iso10126` always add 1 to block-size bytes (a whole block when
the plaintext fills its last block), and decryption checks and removes them (`"wrong padding"`).

```cpp
auto enc = int8 | aes(128, key, cbc(iv, padding_type::cs3)) / int8;    // Kerberos CTS
auto dec = int8 / aes(128, key, cbc(iv, padding_type::iso7816)) | int8;
auto enc8 = int8 | des(3, key24, cfb8(iv8)) / int8;
```

### GCM

```cpp
gcm(iv, aad = {}, tag_size = 16)
```

Galois/Counter Mode, NIST SP 800-38D, for the 128-bit block ciphers: `aes(128, ...)`, `belt`,
`kuznyechik`, `camellia`, `aria`, `seed`, `sm4`, `twofish`, `serpent`, `rc5<64>`, `rc6<32>`. The IV can have any non-zero length (12 bytes is the usual
choice); the tag is 16, 15, 14, 13, 12, 8 or 4 bytes. One message is at most 2^32 - 2 blocks.

### CCM

```cpp
ccm(nonce, aad = {}, tag_size = 16)
```

Counter with CBC-MAC, NIST SP 800-38C / RFC 3610, for the 128-bit block ciphers: `aes(128, ...)`,
`kuznyechik`, `camellia`, `aria`, `seed`, `sm4`, `twofish`, `serpent`. The nonce is 7 to 13 bytes:
with a nonce of `n` bytes the message is shorter than 2^(8(15 - n)) bytes (13 bytes: 65535 bytes at
most, 12 bytes: 16 MiB); the tag is 4, 6, 8, 10, 12, 14 or 16 bytes. Encryption gives
`ciphertext || tag`:

```cpp
(quark_push_iterator{ int8 | aes(128, key, ccm(nonce, aad, 8)) / int8, std::back_inserter(ct) } << pt).finish();
(quark_push_iterator{ int8 / aes(128, key, ccm(nonce, aad, 8)) | int8, std::back_inserter(back) } << ct).finish();
```

CCM puts the length of the message into its first block, so it cannot start before the message
ends: the whole message is kept in memory and the output comes at the end (in `finish()` or at the
end of the pull input). For the same reason decryption outputs nothing unless the tag matches.

### OCB

```cpp
ocb(nonce, aad = {}, tag_size = 16)
```

OCB (OCB3), RFC 7253, for the 128-bit block ciphers (`aes(128, ...)`, `kuznyechik`, `camellia`,
`aria`, `seed`, `sm4`, `twofish`, `serpent`): one pass, about one cipher call per block. The nonce
is 1 to 15 bytes (12 is the usual choice), the tag 1 to 16 bytes (16, 12, 8 are the RFC parameter
sets). Encryption gives `ciphertext || tag`.

### EAX

```cpp
eax(nonce, aad = {}, tag_size = the block size)
```

EAX (Bellare, Rogaway, Wagner): CTR encryption and an OMAC (CMAC) of the nonce, the AAD and the
ciphertext, for the ciphers of OCB and for the 64-bit block ciphers (Blowfish, DES and Triple DES,
RC2, CAST5, IDEA, DESX, HIGHT, SAFER, SKIPJACK, TEA / XTEA, Magma, RC5 and SIMON / SPECK with 64-bit
blocks): the counter, OMAC and the tag are of the block size (GF(2^64) doubling for the 64-bit
blocks, as CMAC). The nonce can have any length (also empty), the tag is 1 to 16 bytes (1 to 8 for a
64-bit block), by default the whole block. Encryption gives `ciphertext || tag`.

### SIV

```cpp
siv(key2)                              // no associated data
siv(key2, ad)                          // one component (even if empty)
siv(key2, ad, nonce)                   // ad, then nonce; an empty nonce is left out
siv(key2, { ad1, ad2, ..., nonce })    // the components as they are
```

SIV, RFC 5297 (AES-SIV-CMAC), for the same ciphers as OCB: deterministic authenticated encryption.
The SIV key `K1 || K2` is split like the XTS key: the cipher key is K1 (S2V, CMAC), `key2` is K2
(CTR) and has the same size; AES-SIV-CMAC-256 is `aes(128, k1, siv(k2, ...))` with two 16-byte
keys. The associated data is a vector of strings, and a nonce, if any, is its last component.
Encryption gives `V || ciphertext` (V: the 16-byte synthetic IV, which is also the tag).

The same key, components and plaintext always give the same output: without a nonce SIV is a key
wrap with associated data, and a repeated nonce reveals only that two messages are equal. So one
encrypter encrypts any number of messages.

### GCM-SIV

```cpp
gcm_siv(nonce, aad = {})
```

AES-GCM-SIV, RFC 8452, for `aes(128, key, ...)` with a 16 or 32-byte key (AEAD_AES_128_GCM_SIV,
AEAD_AES_256_GCM_SIV): POLYVAL and CTR with per-nonce keys derived from the key. The nonce is
12 bytes, the tag 16 bytes; encryption gives `ciphertext || tag`. Like SIV it is nonce misuse
resistant (a repeated nonce reveals only that the messages are equal), so one encrypter encrypts any
number of messages. POLYVAL is computed bit by bit here: correct, not fast.

OCB, EAX, SIV and GCM-SIV keep the whole message in memory, as CCM does (SIV and GCM-SIV need two
passes anyway): the output comes at the end, and decryption outputs nothing unless the tag matches.

### XTS

```cpp
xts(key2, sector = 0, sector_size = 0)
xts(key2, tweak16, sector_size = 0)
```

The tweakable mode for disk sectors, IEEE 1619-2018 / NIST SP 800-38E (XTS-AES), for the 128-bit
block ciphers: `aes(128, ...)`, `kuznyechik`, `camellia`, `aria`, `seed`, `sm4`, `twofish`,
`serpent`. The cipher key is K1, `key2` (K2, the same size) encrypts the tweak: XTS-AES-256 is
`aes(128, k1, xts(k2, ...))` with two 32-byte keys (a 64-byte XTS key is `K1 || K2`).

- The tweak of a data unit is its sequence number (`sector`, a 128-bit little-endian number), or
  16 bytes given as they are.
- `sector_size = 0`: the whole input is one data unit. Otherwise the input is cut into data units
  of `sector_size` bytes (512, 4096, ...), the last one can be shorter, and the tweak goes up by
  one for each: a whole disk image goes through one pipeline, and `sector` is where it starts.
- A data unit is at least 16 bytes; one that is not a multiple of 16 bytes ends with ciphertext
  stealing, so the output is as long as the input. No padding, no IV, no authentication: the same
  sector content under the same key and sector number always gives the same ciphertext, and a
  modified ciphertext decrypts to garbage without an error.
- K1 and K2 must differ (IEEE 1619-2018, NIST SP 800-38E): equal keys are rejected with
  `xts: the two keys must differ`. So the first IEEE 1619 vector (two zero keys) is rejected too.

```cpp
std::vector<unsigned char> k1 = ..., k2 = ...;   // XTS-AES-256: two independent random 32-byte keys
std::vector<unsigned char> image = ...;      // sectors 100, 101, ... of 512 bytes

std::vector<unsigned char> ct, pt;
(quark_push_iterator{ int8 | aes(128, k1, xts(k2, 100, 512)) / int8, std::back_inserter(ct) } << image).finish();
(quark_push_iterator{ aes(128, k1, xts(k2, 100, 512)) | int8, std::back_inserter(pt) } << ct).finish();
// ct.size() == image.size(), pt == image
```

### Key wrap (KW, KWP)

```cpp
kw()      // RFC 3394, NIST SP 800-38F KW
kwp()     // RFC 5649, NIST SP 800-38F KWP
```

The key wraps of the 128-bit block ciphers (AES; the same algorithm is the Camellia key wrap of
RFC 3657 and the SEED one of RFC 4010). KW wraps key data of a multiple of 8 bytes, at least 16,
into 8 bytes more; KWP wraps any key data (1 byte or more), padding it to a multiple of 8.
Unwrapping checks the integrity (`"KW: integrity check failed"`, `"KWP: ..."`) and outputs nothing
if it fails. Both are whole-message transforms:

```cpp
std::vector<unsigned char> wrapped, key;
(quark_push_iterator{ int8 | aes(128, kek, kwp()) / int8, std::back_inserter(wrapped) } << key_data).finish();
(quark_push_iterator{ int8 / aes(128, kek, kwp()) | int8, std::back_inserter(key) } << wrapped).finish();
```

For `belt`, `kwp(header)` is belt-kwp (below); for the other ciphers `kwp()` takes no header.

### CTR-ACPKM (GOST key meshing)

`ciphers/ctr_acpkm.hpp`: the CTR mode of GOST R 34.13-2015 with Kuznyechik or Magma whose key changes
after each section (R 1323565.1.017-2018, RFC 8645 section 6.2.2): the next key is
E_K(D_1) ‖ ... ‖ E_K(D_J), D = 80 81 ... 9f; the counter IV ‖ 0..0 runs on across the sections.

It is a mode of the `kuznyechik` and `magma` quarks, `ctr_acpkm(iv, section_size = 0)` (`modes.hpp`),
streaming like CTR: constant memory, any chunking (the key changes at the first byte of a new section,
wherever it falls in a pushed piece), push and pull. Encryption and decryption are the same xor:

```cpp
(quark_push_iterator{ int8 | kuznyechik(key32, ctr_acpkm(iv8)) / int8, std::back_inserter(ct) } << data).finish();
(quark_push_iterator{ int8 / magma(key32, ctr_acpkm(iv4, 1024)) | int8, std::back_inserter(pt) } << ct).finish();
```

The key and the IV are copied when the converter is made; the key schedule is replaced in place at each
section and the intermediate keys are wiped; `finish()` starts the next message with the first key
again. The function over a whole buffer is built on the quark:

```cpp
auto ct = ctr_acpkm(gost_kexp_cipher::kuznyechik, key32, iv8, data);       // sections of 4096 bytes
auto pt = ctr_acpkm(gost_kexp_cipher::magma, key32, iv4, ct, 1024);         // the same both ways
```

The section size must be a multiple of the block; 0 (the default) takes those of gost-engine: 4096
bytes for Kuznyechik, 1024 for Magma. Errors (when the converter is made, or by the function):
`ctr_acpkm: the key must be 32 bytes`, `ctr_acpkm: wrong IV size, N bytes expected`, `ctr_acpkm: the
section size must be a multiple of N bytes`.

### GOST 28147-89 modes (CNT, CFB, key meshing)

`magma.hpp`: the modes of GOST 28147-89 as gost-engine has them, for the little-endian Magma
(`magma_qrk<std::endian::little>`; with the big-endian one they do not compile), with the CryptoPro key
meshing (RFC 4357 section 2.3.2) as an option, off by default:

- `gost89_cnt(iv8, km = key_meshing::none)`: the gamma mode (гаммирование, gost-engine's `gost89-cnt`): not
  CTR: S = E_K(IV) once, then for each block S.w0 += 0x01010101 (mod 2^32), S.w1 += 0x01010104
  (mod 2^32 - 1), w0 and w1 the little-endian words of bytes 0..3 and 4..7, and the gamma E_K(S);
- `cfb(iv8, km)`: 64-bit CFB (gost-engine's `gost89`); `cfb(iv8)` without `km` is the CFB of the block modes,
  the same output as `cfb(iv8, key_meshing::none)`;
- `key_meshing::cryptopro`: before the block that follows each 1024 bytes the key becomes
  K' = D_K(CryptoProKeyMeshingKey) (ECB of the 32-byte constant) and the register (the counter S, or the last
  ciphertext block) E_K'(register).

```cpp
using gost89 = magma_qrk<std::endian::little, throw_error_handler, gost89_mode>;
// openssl enc -engine gost -gost89-cnt (gost-engine: CryptoPro-A, with the meshing)
(quark_push_iterator{ int8 | gost89{ key32, gost89_cnt(iv8, key_meshing::cryptopro), magma_sbox_CryptoPro_A } / int8,
    std::back_inserter(ct) } << data).finish();
// openssl enc -engine gost -gost89 (CFB, the set of CRYPT_PARAMS, with the meshing)
(quark_push_iterator{ int8 / gost89{ key32, cfb(iv8, key_meshing::cryptopro), magma_sbox_CryptoPro_B } | int8,
    std::back_inserter(pt) } << ct).finish();
```

No padding, the last block can be partial; streaming, constant memory, any chunking, push and pull; the
key and the IV are copied when the converter is made, `finish()` starts the next message with the first key.
CNT is the same both ways. gost-engine 3.0.2 meshes in `gost89`, `gost89-cnt`, `gost89-cnt-12` (the set Z)
and `gost-mac` with every parameter set, `id-Gost28147-89-TestParamSet` too; the caller chooses.
Errors (when the converter is made): `gost89: the key must be 32 bytes`, `gost89: wrong IV size, 8 bytes
expected`.

The MAC of GOST 28147-89 (имитовставка, gost-engine's `gost-mac`) is in `ciphers/gost89_mac.hpp`:

```cpp
// openssl dgst -engine gost -mac gost-mac -macopt hexkey:... (CryptoPro-A, with the meshing, a 4-byte tag)
auto tag = int8 | gost89_mac(magma_qrk<std::endian::little>{ key32, ecb(), magma_sbox_CryptoPro_A }, 4, key_meshing::cryptopro) | base16l;
```

`gost89_mac(cipher, tag_size = 4, km = key_meshing::none, iv = {})`: 16 rounds (K1..K8 twice) over the
blocks chained by xor from the IV (zeros by default; gost-engine's `gost-mac` takes none); the last block
padded with zeros, a message of one block or shorter followed by a zero block (as gost-engine); the tag the
first 1 to 8 bytes. The meshing changes the key only. Not the MAC of GOST R 34.13-2015 (that is
`cmac(magma(key), 4)`). Errors: `gost89_mac: the key must be 32 bytes`, `gost89_mac: the tag size must be 1 to
8 bytes`, `gost89_mac: wrong IV size, 8 bytes expected`, `gost89_mac: the cipher must be given without a mode`.

### KExp15, KImp15 (GOST key export)

```cpp
#include "dataforge/ciphers/gost_kexp.hpp"

auto exported = kexp15(gost_kexp_cipher::kuznyechik, key, k_enc, k_mac, iv8);  // the key and a 16-byte MAC
auto key2 = kimp15(gost_kexp_cipher::kuznyechik, exported, k_enc, k_mac, iv8); // throws if the MAC differs
kexp15(gost_kexp_cipher::magma, key, k_enc, k_mac, iv4)                         // the key and an 8-byte MAC
```

The key export of R 1323565.1.017-2018 (used by RFC 9189 and RFC 9337): CTR (GOST R 34.13-2015, the counter
IV || 0..0) under K_enc of the key and OMAC(K_mac, IV || key); the IV is half a block (8 bytes for Kuznyechik, 4 for
Magma), K_enc and K_mac 32 bytes. `kimp15: integrity check failed` (`std::runtime_error`) if the MAC differs.

### Fernet

```cpp
#include "dataforge/ciphers/fernet.hpp"

auto key = fernet_key_decode("cw_0x689RpI-jtRR7oE8h_eQsKImvJapLeSbXpwF4e4=");  // 32 bytes
std::string token = fernet_encrypt(key, plaintext, now, rng);                // a random IV
std::string t2 = fernet_encrypt(key, plaintext, iv16, timestamp);            // the IV given
auto [plain, ts] = fernet_decrypt(key, token);                               // fernet_plaintext
auto r = fernet_decrypt(key, token, now, 3600);                              // at most an hour old
fernet_token f = fernet_parse(token);                                        // version, timestamp, iv, ciphertext, hmac
```

The Fernet specification (github.com/fernet/spec, `cryptography.fernet` of PyCA): the first 16 bytes of the key
sign (HMAC-SHA256), the last 16 encrypt (AES-128-CBC with PKCS#7); the token is the url-safe base64 (with `=`
padding) of 0x80, the 64-bit big-endian timestamp, the IV, the ciphertext and the HMAC of all that. The
timestamps are seconds of the Unix epoch given by the caller: nothing reads a clock. The token may be written
without the padding and with whitespace around it. Decryption checks the version, the length and the HMAC
(constant time) before it decrypts; any failure is `fernet: invalid token` (`std::runtime_error`), without
saying which check failed. With a TTL, a token older than `ttl` seconds is `fernet: token expired` (checked
after the HMAC), and a timestamp more than 60 seconds in the future (the clock skew of the specification) is an
invalid token. A key that is not 32 bytes or an IV that is not 16 throws `std::invalid_argument`.

### MGM

```cpp
mgm(nonce, aad = {}, tag_size = 0)
```

Multilinear Galois Mode, RFC 9058, for `magma` and `kuznyechik`. The nonce is one block (8 or
16 bytes) with the most significant bit zero; the tag is from 4 bytes to the block size (0 means
the block size). The message and the AAD must not both be empty.

### belt modes (STB 34.101.31)

| Factory | What | Notes |
|---|---|---|
| `dwp(iv, aad)` | belt-dwp, authenticated encryption | 16-byte IV, 8-byte tag |
| `che(iv, aad)` | belt-che, authenticated encryption (2020) | 16-byte IV, 8-byte tag |
| `wbl()` | belt-wbl, wide block encryption | whole message, at least 32 bytes |
| `kwp(header)` | belt-kwp, key wrap | whole message; `header` is 16 bytes, empty means zeros; decryption checks it |
| `sde(iv)` | belt-sde, sector encryption | whole message, a multiple of 16 bytes, at least 32 |
| `bde(iv)` | belt-bde, block disk encryption | streaming, a multiple of 16 bytes |
| `fmt(mod, iv)` | belt-fmt, format preserving encryption | digits, see below |

The whole-message modes produce output only at the end (in `finish()` or at the end of the pull
input); they keep the message in memory.

belt-fmt encrypts a string of 2 to 600 digits `0 <= d < mod` (`2 <= mod <= 65536`) into a string
of the same length and alphabet. The digits are `int16` elements, or `int8` for `mod <= 256`;
the IV is 16 bytes (empty means zeros):

```cpp
std::vector<uint16_t> digits = { 4, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 };
std::vector<uint16_t> enc;
(quark_push_iterator{ int16 | belt(key, fmt(10, iv)) / int16, std::back_inserter(enc) } << std::span{ digits }).finish();
```

Characters must be converted to digit values (and back) before and after the cipher.

### DSTU 7624 modes (Kalyna)

DSTU 7624:2014 defines its own modes for Kalyna, for all three block sizes (128, 256, 512 bits);
they differ from the NIST modes of the same names. `kalyna.hpp`:

| Factory | What | Notes |
|---|---|---|
| `dstu_ctr(iv)` | CTR (gamma) | streaming; the IV is the block; s = E(IV), then s + 1 (little-endian) before each block |
| `dstu_gcm(iv, aad, tag_size)` | GCM | whole message; IV of 1 to block size bytes (zero-padded on the left); tag 8 bytes to the block (0: the block); output C ‖ tag |
| `dstu_gmac(tag_size)` | GMAC | the tag of the input (the GCM tag over it as associated data); no IV |
| `dstu_ccm(nonce, aad, tag_size, nb)` | CCM | whole message; nonce of 1 to block size bytes (zero-padded on the right); tag 8, 16, 32, 48 or 64 bytes, at most the block; `nb` 4 (default), 6 or 8; output C ‖ tag |
| `dstu_xts(iv)` | XTS | whole message; one key; the IV is the block; whole blocks only |
| `dstu_kw()` | key wrap | whole message; whole blocks; the output is one block longer; unwrapping checks the zero block |
| `dstu_cmac(tag_size)` | CMAC | the tag of the input (1 byte to the block, 0: the block); a short last block is padded |

```cpp
// GCM with a 256-bit block, a 32-byte tag
auto ct = int8 | kalyna(256, key64, dstu_gcm(iv32, aad, 32)) / int8;
auto pt = int8 / kalyna(256, key64, dstu_gcm(iv32, aad, 32)) | int8;
// CMAC, a 16-byte tag
auto mac = int8 | kalyna(512, key64, dstu_cmac(16)) / int8 | base16l;
```

GCM uses GF(2^n) of the block size with the little-endian polynomial basis (x^128 + x^7 + x^2 + x + 1,
x^256 + x^10 + x^5 + x^2 + 1, x^512 + x^8 + x^5 + x^2 + 1), as does the tweak of XTS. The modes follow
Bouncy Castle, which checks them against the examples of the standard; where the examples have only
whole blocks, the shorter messages of GCM, GMAC and CCM are zero-padded as Bouncy Castle does them.
XTS and KW take whole blocks only, as in Bouncy Castle (pad a key to wrap yourself). The CMAC of a
message that is not a multiple of the block follows Cryptonite (the padding 0x80 0 ... 0 and E(1, 0,
..., 0) in place of E(0)); Bouncy Castle refuses such messages. GMAC and CMAC have no decryption:
compute the tag and compare.

---

## Authenticated encryption (AEAD)

GCM, CCM, OCB, EAX, GCM-SIV, MGM, belt-dwp, belt-che, ChaCha20-Poly1305, XChaCha20-Poly1305,
Ascon-AEAD128, AEGIS-128L and AEGIS-256 work the same way (SIV too, with `V || ciphertext`, and
XSalsa20-Poly1305 with `tag || ciphertext` instead of `ciphertext || tag`):

- encryption outputs `ciphertext || tag`;
- decryption takes `ciphertext || tag`, keeps the last `tag_size` bytes back while streaming and
  checks the tag in `finish()` (push) or at the end of the input (pull);
- **the plaintext produced before that check is not authenticated yet.** If the check fails
  (`"authentication failed"`), discard everything received for this message;
- an input shorter than the tag gives `"insufficient input data"`;
- one encrypter encrypts one message (see above), except with SIV and GCM-SIV.

CCM, OCB, EAX, SIV, GCM-SIV and XSalsa20-Poly1305 are the exception to the held back stream: they
buffer the whole message, so their decryption outputs the plaintext only after the tag has been
checked.

---

## Stream ciphers

| Quark | Header | Key | Nonce | Counter | Standard |
|---|---|---|---|---|---|
| `chacha20(key, nonce, counter = 0)` | `chacha.hpp` | 32 bytes | 12 bytes (32-bit counter) or 8 bytes (64-bit counter) | in blocks | RFC 8439 |
| `xchacha20(key, nonce, counter = 0)` | `chacha.hpp` | 32 bytes | 24 bytes | in blocks | draft-irtf-cfrg-xchacha |
| `salsa20(key, nonce, counter = 0, rounds = 20)` | `salsa20.hpp` | 32 or 16 bytes | 8 bytes | in blocks, 64-bit | eSTREAM |
| `xsalsa20(key, nonce, counter = 0)` | `salsa20.hpp` | 32 bytes | 24 bytes | in blocks, 64-bit | NaCl |
| `rc4(key, drop = 0)` | `rc4.hpp` | 1 byte or more | none | | RFC 6229 vectors |
| `hc128(key, iv)` | `hc.hpp` | 16 bytes | 16 bytes (IV) | | eSTREAM |
| `hc256(key, iv)` | `hc.hpp` | 32 bytes | 32 bytes (IV) | | eSTREAM |
| `rabbit(key[, iv])` | `rabbit.hpp` | 16 bytes | 8 bytes (IV), optional | | eSTREAM, RFC 4503 |
| `sosemanuk(key, iv)` | `sosemanuk.hpp` | 1 to 32 bytes | 16 bytes (IV) | | eSTREAM |
| `zuc(key, iv)` | `zuc.hpp` | 16 bytes (ZUC-128) or 32 bytes (ZUC-256) | 16 bytes; 25 or 23 bytes for ZUC-256 | | GM/T 0001-2012, 3GPP 128-EEA3; ZUC-256 (2018) |
| `eea3(key, count, bearer, direction)` | `zuc.hpp` | 16 bytes | from COUNT (32 bits), BEARER (5 bits), DIRECTION (0 or 1) | | 3GPP 128-EEA3 |

```cpp
int8 | chacha20(key, nonce) / int8          // encryption
chacha20(key, nonce) | int8                 // decryption
```

- The counter selects the first 64-byte block of the keystream (RFC 8439's examples start at 1).
  When a 32-bit counter would wrap, the converter reports `"chacha20: keystream exhausted, ..."`.
- `salsa20` also has the reduced-round variants: `rounds` is 20, 12 or 8.
- `rc4(key, drop)` discards the first `drop` bytes of the keystream (RC4-drop[N]; 768 or 3072
  are common). `rc4_qrk(key, n, skip_bits)` is the generalized RC4 with an S-box of 2^n n-bit
  words (n = 1..16) that skips `skip_bits` bits. RC4 is broken; use it for compatibility only.
- HC-128, HC-256, Rabbit and SOSEMANUK follow the byte order of their eSTREAM reference code (as
  Crypto++). RFC 4503 prints the Rabbit vectors with the bytes reversed; HC-256 builds the key and IV
  words in the peculiar order of its reference code. `rabbit(key)` without an IV is a different
  keystream from `rabbit(key, zero IV)`.
- ZUC writes its 32-bit keystream words big-endian. The ZUC-256 IV is 25 bytes as in its
  specification (IV0..IV16, then eight 6-bit values IV17..IV24, each byte below 64) or 23 bytes, the
  packing of GmSSL (the eight 6-bit values in 6 bytes, the high bits first). EEA3 and EIA3 are
  defined for any number of bits; the quarks take whole bytes.

### ChaCha20-Poly1305

```cpp
chacha20_poly1305(key, nonce, aad = {})      // RFC 8439, 12-byte nonce
xchacha20_poly1305(key, nonce, aad = {})     // 24-byte nonce
```

The 16-byte tag is appended to the ciphertext; the [AEAD rules](#authenticated-encryption-aead)
apply. With random nonces prefer `xchacha20_poly1305`: 24 bytes are safe to choose at random.

### XSalsa20-Poly1305 (secretbox)

```cpp
xsalsa20_poly1305(key, nonce)                // salsa20.hpp: a 32-byte key, a 24-byte nonce
```

The `crypto_secretbox_easy` of libsodium (NaCl `crypto_secretbox` without its 16 leading zero
bytes): the output is the 16-byte tag followed by the ciphertext, there is no associated data. The
tag comes first, so the whole message is collected, in both directions; decryption outputs nothing
unless the tag is right.

### Ascon-AEAD128

```cpp
ascon_aead128(key, nonce, aad = {})          // ascon.hpp: a 16-byte key and nonce, a 16-byte tag
```

NIST SP 800-232 (2025), the lightweight standard: small state, fast in software without AES
instructions. The hash functions of the same standard are in `hashes/ascon.hpp`:
`int8 | ascon_hash256` (32 bytes), `ascon_xof128(size)` and `ascon_cxof128(size, custom)` (a
customization string of at most 256 bytes). They follow SP 800-232, not the Ascon v1.2 of the
competition (other byte order and constants, other results).

### AEGIS-128L, AEGIS-256, AEGIS-128X, AEGIS-256X, AEGISMAC

```cpp
aegis128l(key, nonce, aad = {}, tag_size = 32)   // aegis.hpp: a 16-byte key and nonce
aegis256(key, nonce, aad = {}, tag_size = 32)    // a 32-byte key and nonce: random nonces are safe
aegis128x2(key, nonce, aad, tag_size)            // also aegis128x4: the parallel modes of 128L
aegis256x2(key, nonce, aad, tag_size)            // also aegis256x4: the parallel modes of 256
aegis128l_mac(key, nonce, tag_size = 32)         // AEGISMAC: int8 | aegis128l_mac(key, nonce) | base16l;
                                                 // also aegis128x2_mac, aegis128x4_mac, aegis256_mac,
                                                 // aegis256x2_mac, aegis256x4_mac
```

AEGIS-128X and AEGIS-256X run 2 or 4 instances of 128L / 256 side by side (the degree; separated by a
context byte, so their ciphertexts differ from 128L / 256); the rate grows to 64 or 128 bytes
(128X) and 32 or 64 bytes (256X). They are meant for the vector AES instructions; here they run
the lanes one after another. AEGISMAC is the MAC of the RFC: unlike the AEAD, a (key, nonce) pair
may authenticate any number of messages; the converter gives the tag at each `finish()` and starts
again. It must not be used as a hash.

RFC 10032, as `crypto_aead_aegis128l` / `crypto_aead_aegis256` of libsodium; the
tag is 32 bytes (the default, as libsodium) or 16. Built on the AES round function; here it uses
lookup tables (as the AES implementation of the library) and no AES instructions.

---

## MACs and key derivation

| Function | Header | Output |
|---|---|---|
| `int8 \| hmac(hash, key)` | `hashes/hmac.hpp` | HMAC (RFC 2104) over any hash quark: `sha256`, `sha3_512`, `streebog256`, `belt_hash` (belt-hmac), `blake2b512`, ...; the tag has the size of the digest |
| `int8 \| gmac(cipher, iv, tag_size = 16)` | `gmac.hpp` | GMAC (NIST SP 800-38D): the GCM tag of the input as associated data, over a 128-bit block cipher quark without a mode: `gmac(aes(128, key), iv)`; tag_size 16, 15, 14, 13, 12, 8 or 4; one message per IV (a second one is refused) |
| `int8 \| cmac(cipher, tag_size = 0)` | `cmac.hpp` | CMAC (NIST SP 800-38B, RFC 4493) over a block cipher quark without a mode with a 64 or 128-bit block: `cmac(aes(128, key))`, `cmac(des(3, key))`; the MAC of GOST R 34.13-2015 is `cmac(kuznyechik(key), 8)`, `cmac(magma(key), 4)`; tag_size 0 is the block size |
| `int8 \| gost89_mac(cipher, tag_size = 4, km = key_meshing::none, iv = {})` | `gost89_mac.hpp` | the MAC of GOST 28147-89 (gost-engine's `gost-mac`) over `magma_qrk<std::endian::little>` without a mode, optionally with the CryptoPro key meshing: see [GOST 28147-89 modes](#gost-28147-89-modes-cnt-cfb-key-meshing) |
| `int8 \| pbkdf2(hash, salt, iterations, size)` | `hashes/kdf.hpp` | PBKDF2 (RFC 8018) with HMAC: a key of `size` bytes from the password (the input) |
| `int8 \| hkdf(hash, salt, info, size)` | `hashes/kdf.hpp` | HKDF (RFC 5869): a key of `size` bytes (at most 255 digests) from the secret IKM (the input) |
| `int8 \| hkdf_expand(hash, info, size)`, `int8 \| hkdf_extract(hash, salt)` | `hashes/kdf.hpp` | the two steps of HKDF: OKM from PRK, PRK from IKM (`hkdf_extract` is `hmac(hash, salt)`) |
| `kdf2(hash, z, size, info = {})`, `kdf3(hash, z, size, info = {})` | `hashes/kdf.hpp` | KDF2 and KDF3 of ANSI X9.44 (KDF2 is also the KDF of ANSI X9.63, ISO 18033-2 and SEC 1): Hash(Z \|\| counter \|\| info) and Hash(counter \|\| Z \|\| info), the counter 32-bit big-endian from 1; functions only |
| `kdf_gostr3411_2012_256(key, label, seed)`, `kdf_tree_gostr3411_2012_256(key, label, seed, size, r = 1)` | `hashes/gost_kdf.hpp` | the KDFs of R 50.1.113-2016 (RFC 7836 4.4, 4.5) on HMAC-Streebog-256: 32 bytes; `size` bytes of HMAC(K, [i]_r \|\| label \|\| 00 \|\| seed \|\| [L]) |
| `int8 \| scrypt(salt, N, r, p, size)` | `hashes/scrypt.hpp` | scrypt (RFC 7914): a key of `size` bytes from the password; N a power of 2 (the cost), r the block size, p the parallelization; the memory is 128 r N bytes |
| `int8 \| argon2id(salt, passes, memory_kib, lanes, size)`, also with `secret, ad`; `argon2i`, `argon2d` | `hashes/argon2.hpp` | Argon2 version 1.3 (RFC 9106): the raw tag of `size` bytes (at least 4) from the password; the salt is at least 8 bytes. `argon2id(argon2_version::v10, salt, ...)`: the older version 1.0 (0x10) of the reference implementation |
| `evp_bytes_to_key(hash, password, salt, count, key_len, iv_len)` | `hashes/evp_kdf.hpp` | EVP_BytesToKey of OpenSSL (`openssl enc` without `-pbkdf2`): `{ key, iv }`; the salt empty or 8 bytes; functions only |
| `bcrypt_hash(password, salt16, cost, version = v2b)`, `bcrypt_verify(password, s)` | `hashes/bcrypt.hpp` | bcrypt (OpenBSD): the 60-character `$2b$<cost>$...` string; cost 4 to 31; functions only |
| `int8 \| kmac128(key, size, custom = {})`, `kmac256`, `kmacxof128`, `kmacxof256` | `hashes/kmac.hpp` | KMAC and KMACXOF (NIST SP 800-185): a tag of `size` bytes, a key of any length, an optional customization string |
| `int8 \| blake3_keyed(key, size = 32)`, `int8 \| blake3_derive_key(context, size = 32)` | `hashes/blake3.hpp` | BLAKE3 keyed_hash (a 32-byte key) and derive_key (the input is the key material); `blake3(size = 32)` is the hash; any output size |
| `int8 \| skein512(bits, key)`, `skein256`, `skein1024` | `hashes/skein.hpp` | Skein-MAC (Skein 1.3) with a key of any length; without a key the Skein hash; the output size in bits |
| `int8 \| siphash(key, c = 2, d = 4)`, `siphash128(key, c = 2, d = 4)` | `hashes/siphash.hpp` | SipHash-c-d with a 16-byte key: an 8 or 16-byte tag (the little-endian words, as the reference implementation outputs them) |
| `int8 \| eia3(key, count, bearer, direction)` | `zuc.hpp` | the 4-byte 128-EIA3 MAC (3GPP; ZUC-128) |
| `int8 \| zuc_mac(key, iv, tag_size = 4)` | `zuc.hpp` | the ZUC MAC with a raw IV: ZUC-128 (a 4-byte tag, the EIA3 algorithm) or ZUC-256 (a 4, 8 or 16-byte tag; the IV as for `zuc`) |
| `int8 \| poly1305(key)` | `poly1305.hpp` | 16-byte Poly1305 tag (RFC 8439); the 32-byte key is used for one message only |
| `int8 \| belt_mac(key)` | `belt.hpp` | 8-byte belt-mac (STB 34.101.31) |
| `belt_krp(key, size, level, header)` | `belt.hpp` | belt-krp: a key of `size` bytes bound to a 12-byte level and a 16-byte header |
| `hchacha20(key, nonce16)` | `chacha.hpp` | 32-byte HChaCha20 subkey |
| `hsalsa20(key, nonce16)` | `salsa20.hpp` | 32-byte HSalsa20 subkey |

```cpp
std::string tag;
(quark_push_iterator{ int8 | poly1305(otk) | base16l, std::back_inserter(tag) } << message).finish();
```

A second message through the same `poly1305` converter is refused
(`"poly1305: one-time key reuse, ..."`).

HMAC takes the hash as its quark (include the hash header too) and a key of any length; a key
longer than the block of the hash is hashed first. The keyed state is computed once, when the
converter is made, so one converter authenticates many messages (`finish()` after each):

```cpp
#include "dataforge/hashes/hmac.hpp"
#include "dataforge/hashes/sha2.hpp"

std::string tag;
(quark_push_iterator{ int8 | hmac(sha256, "key"sv) | base16l, std::back_inserter(tag) }
    << "The quick brown fox jumps over the lazy dog"sv).finish();
// f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8
```

MD6 (its own converter) and SHAKE (an extendable-output function) are not accepted.

The key derivation quarks collect the whole input (the password, IKM or PRK) and output the key in
`finish()`. Each also has a function form that returns the key; the secret comes first after the
hash: `pbkdf2(hash, password, salt, iterations, size)`, `hkdf(hash, ikm, salt, info, size)`,
`hkdf_expand(hash, prk, info, size)`, `hkdf_extract(hash, ikm, salt)`. Wrong parameters (zero
iterations, an empty or too long key) throw `std::invalid_argument`.

The key of a cipher is a parameter of its quark, not data of the stream, so a derived key cannot
flow into a cipher within one pipeline: derive the key first, then make the cipher with it.

```cpp
#include "dataforge/hashes/kdf.hpp"
#include "dataforge/hashes/sha2.hpp"
#include "dataforge/ciphers/aes.hpp"

auto key = pbkdf2(sha256, password, salt, 600000, 32);  // std::vector<unsigned char>, 32 bytes
(quark_push_iterator{ int8 | aes(128, key, gcm(iv)) / int8, std::back_inserter(ciphertext) }  // AES-256-GCM
    << plaintext).finish();

std::string okm;                                         // the same through a pipeline
(quark_push_iterator{ int8 | hkdf(sha256, salt, "context"sv, 42) | base16l, std::back_inserter(okm) }
    << ikm).finish();
```

For passwords use scrypt or Argon2 rather than PBKDF2: they also take memory, which makes
guessing with many parallel cores expensive. RFC 9106 recommends Argon2id with 1 pass, 2 GiB and
4 lanes, or 3 passes, 64 MiB and 4 lanes when the memory is short; RFC 7914 used N = 2^20,
r = 8, p = 1 for files. The memory is allocated for each derivation (`std::bad_alloc` if it is not
available), and the lanes are computed one after another on the calling thread: the result is that
of p lanes, the time that of one thread. Argon2 returns the raw tag, not the encoded
`$argon2id$v=19$...` string. The function forms take the password first:
`scrypt(password, salt, N, r, p, size)`,
`argon2id(password, salt, passes, memory_kib, lanes, size[, secret, ad])`.

```cpp
#include "dataforge/hashes/argon2.hpp"

auto key = argon2id(password, salt, 3, 64 * 1024, 4, 32);  // t = 3, m = 64 MiB, p = 4, 32 bytes

std::string tag;                                           // the same through a pipeline
(quark_push_iterator{ int8 | argon2id(salt, 3, 64 * 1024, 4, 32) | base16l, std::back_inserter(tag) }
    << password).finish();
```

The key of `openssl enc` without `-pbkdf2` (and of the old encrypted PEM files) is EVP_BytesToKey:
D_1 = H^count(password || salt), D_i = H^count(D_(i-1) || password || salt), cut into the key and the IV.
`openssl enc` takes count 1 and SHA-256 (MD5 before OpenSSL 1.1.0; `-md` chooses). The salt is empty
(`-nosalt`) or 8 bytes, count at least 1, key_len + iv_len from 1 to 1024 (`std::invalid_argument`
otherwise). The file of `openssl enc` is `Salted__`, the salt, the ciphertext; or only the ciphertext:

```cpp
#include "dataforge/hashes/evp_kdf.hpp"
#include "dataforge/hashes/sha2.hpp"

auto [salt, payload] = openssl_salted_split(file);           // no "Salted__": an empty salt, payload = file
auto k = evp_bytes_to_key(sha256, password, salt, 1, 32, 16); // k.key, k.iv: AES-256-CBC
(quark_push_iterator{ int8 / aes(128, k.key, cbc(k.iv, padding_type::pkcs)) | int8, std::back_inserter(plain) }
    << payload).finish();
auto file2 = openssl_salted_join(salt, payload);             // an empty salt: no header
auto k2 = evp_bytes_to_key(md5, password, {}, 1, 32, 16);     // -md md5 -nosalt
```

`openssl_salted_split` throws `std::runtime_error` (`openssl enc: the salt header is truncated`) for data
that begins with `Salted__` but is shorter than 16 bytes. OpenSSL 3 writes no header when the salt is given
with `-S`. EVP_BytesToKey with count 1 is a weak password hash: use it to read and write the files of
`openssl enc`, not for new formats.

bcrypt (Provos, Mazieres; OpenBSD) is EksBlowfish with 2^cost rounds of the key schedule, written as the
modular crypt string `$2b$<cost>$<22 characters of the salt><31 of the hash>` in bcrypt's base64
(`./A-Za-z0-9`):

```cpp
#include "dataforge/hashes/bcrypt.hpp"

std::string s = bcrypt_hash(password, salt16, 12);                          // "$2b$12$..."
std::string s2 = bcrypt_hash(password, 12, bcrypt_version::v2b, rng);       // a random salt (rng: pubkey_random)
bool ok = bcrypt_verify(password, s);                                       // constant-time comparison
bcrypt_parts p = bcrypt_parse(s);                                           // version, cost, salt[16], hash[23]
bcrypt_hash(password, salt16, 31, bcrypt_version::v2b, progress);           // with a progress callback
```

The password is taken as bytes; a NUL is appended and at most 72 bytes of the key are used, as in the
reference: a longer password counts by its first 72 bytes. `$2b$` and `$2y$` are the same algorithm; `$2a$` is
the same up to 254 bytes and, for longer passwords, wraps the length modulo 256 as OpenBSD did before 2b (a
255-byte password becomes its first byte repeated). `$2x$` (the sign bug of crypt_blowfish) is rejected. The
cost is 4 to 31, every step doubles the time: cost 31 takes days, so the progress callback (a step per round,
total 2^cost, called every 16 rounds) can cancel with `operation_cancelled`. A wrong salt size or cost and a
malformed string throw `std::invalid_argument`. The S-box lookups depend on the password: not constant time
against cache timing, as every table-driven bcrypt.

KMAC and SipHash are streaming MACs like HMAC: the key (and the customization string of KMAC)
is read when the converter is made, and one converter authenticates many messages. KMAC binds the
output size into the tag; a shorter output of KMACXOF is a prefix of a longer one. SipHash is a
fast keyed hash for short inputs (hash tables against flooding), not a general MAC: its tag is
64 or 128 bits.

Pass strings as `std::string_view` (`"salt"sv`): a string literal as such is an array that ends
with its `'\0'`, which would become a byte of the salt.

---

## Public key: SM2, SM9

`pubkey/sm2.hpp`: SM2 (GB/T 32918-2016, GM/T 0003-2012) over the curve sm2p256v1 with SM3 (the hash
is `int8 | sm3` of `hashes/sm3.hpp`; `hmac(sm3, key)` works too). The private key is 32 bytes
(big-endian, in [1, n - 2]); the public key is 65 bytes `04 || x || y` (64 bytes `x || y` and the
compressed `02 / 03 || x` are accepted too).

```cpp
#include "dataforge/pubkey/sm2.hpp"

auto priv = sm2_generate_private_key();                 // std::array<unsigned char, 32>
auto pub = sm2_public_key(priv);                        // std::array<unsigned char, 65>

std::vector<unsigned char> sig, ct, pt;
(quark_push_iterator{ int8 | sm2_sign(priv), std::back_inserter(sig) } << message).finish();
(quark_push_iterator{ int8 | sm2_verify(pub, sig), std::back_inserter(pt) } << message).finish(); // throws if wrong
(quark_push_iterator{ int8 | sm2_encrypt(pub), std::back_inserter(ct) } << message).finish();
(quark_push_iterator{ int8 | sm2_decrypt(priv), std::back_inserter(pt) } << ct).finish();
```

| Function | Output |
|---|---|
| `int8 \| sm2_sign(priv, id = "1234567812345678", format = raw, rng = {})` | the signature of the input: the message is hashed as a stream (Z_A first), the signature comes out in `finish()`; `raw` is r \|\| s (64 bytes), `der` the SEQUENCE of two INTEGERs (GM/T 0009, OpenSSL) |
| `int8 \| sm2_verify(pub, signature, id = ..., format = raw)` | nothing; a wrong signature throws `sm2: signature verification failed` in `finish()` |
| `int8 \| sm2_encrypt(pub, format = c1c3c2, rng = {})` | C1 \|\| C3 \|\| C2 (GB/T 32918-2016): the whole input is collected and encrypted in `finish()`; `c1c2c3` is the order of the 2010 draft, `der` the SEQUENCE of GM/T 0009 (OpenSSL) |
| `int8 \| sm2_decrypt(priv, format = c1c3c2)` | the plaintext; `sm2: decryption failed` if C3 does not match |
| `sm2_sign_message(priv, msg, id, format, rng)`, `sm2_verify_message(pub, msg, signature, id, format)`, `sm2_encrypt_message(pub, msg, format, rng)`, `sm2_decrypt_message(priv, ct, format)` | the same as functions; `sm2_verify_message` returns `bool` |
| `sm2_za(pub, id)` | Z_A = SM3(ENTL \|\| ID \|\| a \|\| b \|\| xG \|\| yG \|\| xA \|\| yA) |
| `sm2_key_exchange(priv, id, initiator, rng = {})` | one party of the key exchange (GB/T 32918.3), see below |
| `sm2_key_exchange(priv, id, initiator, sm2_ephemeral_key, r)` | the same with the ephemeral private key r given (32 bytes, big-endian, in [1, n - 1]; otherwise `std::invalid_argument` "sm2: wrong ephemeral private key...") |

The user ID defaults to `"1234567812345678"` (GM/T 0009, the default of OpenSSL 3); a string literal
is taken without its terminating zero, any byte span works. The random numbers (k, the ephemeral
keys, `sm2_generate_private_key`) come from `std::random_device` unless an `sm2_random` is given: a
`std::function<void(unsigned char*, size_t)>` that fills the buffer (the tests give a fixed k this
way to reproduce the examples of the standard).

```cpp
sm2_key_exchange a{ priv_a, "ALICE123@YAHOO.COM"sv, true };    // the initiator
sm2_key_exchange b{ priv_b, "BILL456@YAHOO.COM"sv, false };    // the responder
// A sends a.ephemeral_key() (65 bytes) to B, B sends b.ephemeral_key() to A
auto kb = b.compute(pub_a, "ALICE123@YAHOO.COM"sv, a.ephemeral_key(), 16);
auto ka = a.compute(pub_b, "BILL456@YAHOO.COM"sv, b.ephemeral_key(), 16);
// ka.key == kb.key (16 bytes); the optional confirmation: B sends kb.confirmation (SB), A compares it
// with ka.expected_confirmation, sends ka.confirmation (SA), B compares it with kb.expected_confirmation
```

A given ephemeral private key (the tag `sm2_ephemeral_key`) makes a run reproducible: the examples of
the standard, or a check of another implementation with both sides' inputs. The private key and r
are wiped when the object is destroyed.

The arithmetic is in `detail/ecc/`: 256-bit integers in 64-bit limbs where the compiler multiplies
64 x 64 -> 128 bits (`unsigned __int128` on GCC and Clang, `_umul128` / `__umulh` on MSVC), 32-bit
limbs otherwise; Montgomery multiplication, inversion by Fermat, Jacobian coordinates, a 4-bit
window. It is written for correctness and is not constant-time: timing and other side channels are
out of scope here (see the note at the top of this page).

### SM9 (identity-based)

`pubkey/sm9.hpp`: SM9 (GM/T 0044-2016, GB/T 38635-2020) over its 256-bit BN curve with the R-ate
pairing. A key generation center holds a master key (32 bytes) and publishes the master public key;
it extracts the private key of each user from the user's ID. Anyone verifies a signature of an ID,
or encrypts to an ID, with the master public key alone.

```cpp
#include "dataforge/pubkey/sm9.hpp"

auto ks = sm9_generate_master_key();              // the signature master key, 32 bytes
auto ppubs = sm9_sign_master_public_key(ks);      // Ppub-s, 129 bytes (G2)
auto ds = sm9_sign_user_key(ks, "Alice");         // 65 bytes (G1), given to Alice
std::vector<unsigned char> sig, ct, pt;
(quark_push_iterator{ int8 | sm9_sign(ds, ppubs), std::back_inserter(sig) } << message).finish();
bool ok = sm9_verify_message(ppubs, "Alice", message, sig);

auto ke = sm9_generate_master_key();              // the encryption master key
auto ppube = sm9_encrypt_master_public_key(ke);   // Ppub-e, 65 bytes (G1)
auto de = sm9_encrypt_user_key(ke, "Bob");        // 129 bytes (G2), given to Bob
(quark_push_iterator{ int8 | sm9_encrypt(ppube, "Bob"), std::back_inserter(ct) } << message).finish();
(quark_push_iterator{ int8 | sm9_decrypt(de, "Bob"), std::back_inserter(pt) } << ct).finish();
auto ct4 = sm9_encrypt_message(ppube, "Bob", message, sm9_encryption_mode::sm4_cbc); // C2 with SM4
auto pt4 = sm9_decrypt_message(de, "Bob", ct4, sm9_encryption_mode::sm4_cbc);
// as GmSSL: SM9Cipher with C3 = HMAC-SM3; its decryption takes the mode from the ciphertext
auto ctg = sm9_encrypt_message(ppube, "Bob", message, sm9_encryption_options{ .format = sm9_ciphertext_format::der,
    .mac = sm9_mac::hmac_sm3 });
auto ptg = sm9_decrypt_message(de, "Bob", ctg, sm9_ciphertext_format::der);
```

| Function | Output |
|---|---|
| `sm9_generate_master_key(rng = {})` | a master key (a scalar in [1, n - 1], 32 bytes) |
| `sm9_sign_master_public_key(ks)`, `sm9_encrypt_master_public_key(ke)` | Ppub-s = ks P2 (`04 \|\| x \|\| y` over Fp2, 129 bytes), Ppub-e = ke P1 (65 bytes) |
| `sm9_sign_user_key(ks, id, hid = 1)`, `sm9_encrypt_user_key(ke, id, hid = 3)`, `sm9_exchange_user_key(ke, id)` | the private keys ds (G1, 65 bytes), de (G2, 129 bytes; hid 2 for the key exchange) |
| `int8 \| sm9_sign(ds, ppubs, format = raw, rng = {})` | h \|\| S (32 + 65 bytes) or `der` (SEQUENCE { h OCTET STRING, S BIT STRING }, as GmSSL); the message is hashed as a stream |
| `int8 \| sm9_verify(ppubs, id, signature, hid = 1, format = raw)` | nothing; `sm9: signature verification failed` in `finish()` |
| `int8 \| sm9_encrypt(ppube, id, hid = 3, rng = {})`, `int8 \| sm9_decrypt(de, id)` | C1 (x \|\| y, 64 bytes) \|\| C3 (32) \|\| C2: the KDF stream variant of the standard (C2 = M ^ K1), C3 = SM3(C2 \|\| K2); the whole input is collected |
| `int8 \| sm9_encrypt(ppube, id, mode, hid = 3, rng = {})`, `int8 \| sm9_decrypt(de, id, mode)` | the same with the cipher `sm9_encryption_mode`: `stream`, `sm4_ecb` (PKCS#7 padding; the block cipher example of the standard), `sm4_cbc` (IV \|\| SM4-CBC, PKCS#7), `sm4_ofb`, `sm4_cfb` (IV \|\| C, 128-bit CFB); K1 is then 16 bytes, the IV comes from `rng`. The values of the modes are the EnType of GmSSL and gmsm; the raw ciphertext does not hold the mode, so the decryption is given the same one |
| `int8 \| sm9_encrypt(ppube, id, options, rng = {})`, `int8 \| sm9_decrypt(de, id, format)` | `sm9_encryption_options`: `mode`, `format` (`sm9_ciphertext_format::raw`, or `der`: SM9Cipher of GM/T 0080, SEQUENCE { EnType INTEGER, C1 BIT STRING (04 \|\| x \|\| y), C3 OCTET STRING, CipherText OCTET STRING }, as GmSSL and gmsm), `mac` (`sm9_mac::sm3`: C3 = SM3(C2 \|\| K2) of the standard and gmsm; `hmac_sm3`: HMAC-SM3 with the key K2 over C2, as GmSSL), `hid`. The decryption of `der` takes the mode from EnType (`raw`: the stream); every decryption takes either C3 |
| `sm9_sign_message`, `sm9_verify_message`, `sm9_encrypt_message`, `sm9_decrypt_message` | the same as functions |
| `sm9_wrap_key(ppube, id, klen, hid = 3, rng = {})`, `sm9_unwrap_key(de, id, ciphertext, klen)` | the key encapsulation: `{ key, ciphertext }`, the encapsulation is 64 bytes (x \|\| y) |
| `sm9_key_exchange(key, ppube, own_id, peer_id, initiator, hid = 2, rng = {})` | one party of the key exchange: `ephemeral_key()` (65 bytes) to send, `compute(peer_ephemeral, klen)` gives `key`, `confirmation` and `expected_confirmation` as for SM2 |
| `sm9_key_exchange(key, ppube, own_id, peer_id, initiator, sm9_ephemeral_key, r, hid = 2)` | the same with the ephemeral private key r given (32 bytes, in [1, N - 1]; otherwise "sm9: wrong ephemeral private key..."); the private key and r are wiped by the destructor |

The byte order of the points and of the pairing values is the one of the standard and GmSSL (the
coefficients of Fp2, Fp4 and Fp12 from the highest). GmSSL writes only the KDF stream with the HMAC-SM3
C3 in SM9Cipher, and decrypts messages of at most 255 bytes. A pairing takes about 3 ms on a desktop x64 core (an
affine Miller loop, not optimized); like SM2 the arithmetic is not constant-time.

`pubkey/sm9_keys.hpp`: the keys in PKCS#8 and PEM as GmSSL writes them, with the OIDs of GM/T 0080 (sm9
1.2.156.10197.1.302, sm9sign .302.1, sm9encrypt .302.3).

```cpp
#include "dataforge/pubkey/sm9_keys.hpp"

std::string msk = sm9_master_key_to_pem(sm9_key_kind::sign_master, ks, "P@ssw0rd"sv); // encrypted, as GmSSL
std::string mpk = sm9_master_public_key_to_pem(ppubs);                               // SM9 SIGN MASTER PUBLIC KEY
std::string uk = sm9_user_key_to_pem(ds, ppubs, "123456"sv);
sm9_private_key k = sm9_private_key_from_pem(uk, "123456"sv); // k.kind == sm9_key_kind::sign_user, k.key == ds
auto p = sm9_master_public_key_from_pem(mpk);                  // Ppub-s
```

| Function | Output |
|---|---|
| `sm9_master_key_to_der(kind, key)`, `sm9_master_key_to_pem(kind, key)` | PKCS#8 of a master key: the algorithm sm9 with the parameters sm9sign (`kind` `sm9_key_kind::sign_master`) or sm9encrypt (`encrypt_master`), the private key SEQUENCE { INTEGER ks or ke, BIT STRING Ppub-s or Ppub-e }; `PRIVATE KEY` |
| `sm9_user_key_to_der(key, master_public_key)`, `sm9_user_key_to_pem(key, master_public_key)` | PKCS#8 of a user key: the algorithm sm9sign (ds, 65 bytes) or sm9encrypt (de, 129 bytes; also the keys of the key exchange, as GmSSL), the private key SEQUENCE { BIT STRING ds or de, BIT STRING Ppub-s or Ppub-e } |
| `sm9_master_key_to_pem(kind, key, password, options = sm9_pbes2_options())`, `sm9_user_key_to_pem(key, master_public_key, password, options = ...)` | `ENCRYPTED PRIVATE KEY`; `sm9_pbes2_options()` is PBKDF2-HMAC-SM3 under the OID of GmSSL (`pbes2_prf::hmac_sm3_gmssl`) with SM4-CBC, the only form GmSSL reads (it keeps its SM9 private keys encrypted only) |
| `sm9_private_key_from_der(der)`, `sm9_private_key_from_pem(text)`, `sm9_private_key_from_pem(text, password, limits = {})` | `sm9_private_key` { `kind`, `key`, `master_public_key` }: any of the four kinds; also the forms of gmsm (NULL parameters of a user key, a bare INTEGER or BIT STRING inside); the master public key of a master key is checked against it (computed if absent) |
| `sm9_master_public_key_to_der(p)`, `sm9_master_public_key_to_pem(p)` | SEQUENCE { BIT STRING Ppub }; `SM9 SIGN MASTER PUBLIC KEY` (129 bytes) or `SM9 ENC MASTER PUBLIC KEY` (65 bytes) |
| `sm9_master_public_key_from_der(der)`, `sm9_master_public_key_from_pem(text)` | Ppub-s (129 bytes) or Ppub-e (65 bytes); also a bare BIT STRING (gmsm) |

---

## Public key: Curve25519, Curve448

`pubkey/curve25519.hpp`: the key agreement X25519 (RFC 7748) and the signatures Ed25519,
Ed25519ctx and Ed25519ph (RFC 8032). `pubkey/curve448.hpp`: X448 and Ed448, Ed448ph. Keys and
signatures are raw bytes as in the RFCs; a private key is random bytes.

```cpp
#include "dataforge/pubkey/curve25519.hpp"

auto a = x25519_generate_private_key();                 // std::array<unsigned char, 32>
auto pa = x25519_public_key(a);                         // 32 bytes, sent to the peer
auto secret = x25519(a, pb);                            // 32 bytes; the peer gets the same from x25519(b, pa)

auto k = ed25519_generate_private_key();                // 32 bytes
auto pub = ed25519_public_key(k);                       // 32 bytes
std::vector<unsigned char> sig;
(quark_push_iterator{ int8 | ed25519_sign(k), std::back_inserter(sig) } << message).finish(); // 64 bytes
bool ok = ed25519_verify_message(pub, message, sig);
(quark_push_iterator{ int8 | ed25519_verify(pub, sig), [](auto) {} } << message).finish();    // throws if wrong
auto sig_ph = ed25519_sign_message(k, message, eddsa_variant::ph, "context"_bs);              // Ed25519ph
```

| Function | Output |
|---|---|
| `x25519_generate_private_key(rng = {})`, `x448_generate_private_key(rng = {})` | 32 / 56 random bytes (clamped when used) |
| `x25519_public_key(k)`, `x448_public_key(k)` | the u-coordinate of k 9 / k 5, 32 / 56 bytes |
| `x25519(k, peer_public)`, `x448(k, peer_public)` | the shared secret, 32 / 56 bytes; `x25519: the shared secret is zero` (`std::runtime_error`) for a public key of small order (RFC 7748 6.1). Hash the secret with both public keys before using it as a key (HKDF) |
| `ed25519_generate_private_key(rng = {})`, `ed448_generate_private_key(rng = {})` | 32 / 57 random bytes |
| `ed25519_public_key(k)`, `ed448_public_key(k)` | 32 / 57 bytes |
| `int8 \| ed25519_sign(k, variant = pure, context = {})`, `int8 \| ed448_sign(...)` | R \|\| S, 64 / 114 bytes; the message is collected (EdDSA reads it twice) |
| `int8 \| ed25519_verify(pub, signature, variant = pure, context = {})`, `int8 \| ed448_verify(...)` | nothing; `ed25519: signature verification failed` in `finish()`; the message is hashed as a stream |
| `ed25519_sign_message`, `ed25519_verify_message` (-> `bool`), `ed448_sign_message`, `ed448_verify_message` | the same as functions |

`eddsa_variant`: `pure` (Ed25519 without a context; Ed448 with a context of up to 255 bytes), `ctx`
(Ed25519ctx; for Ed448 the same as `pure`), `ph` (Ed25519ph, Ed448ph: the message is hashed first
with SHA-512 / SHAKE256 to 64 bytes). The verification is the cofactored equation of RFC 8032
([c][S]B = [c]R + [c][k]A) and rejects S >= L and non-canonical encodings of R and A; a public key
or R that is not a point fails the verification. Points in extended twisted Edwards coordinates over
the same Montgomery field arithmetic as SM2 (both limb types); X25519 and X448 by the Montgomery
ladder of RFC 7748. Not constant-time: the arithmetic is written for correctness, not hardened
against timing or other side channels.

### crypto_box (NaCl / libsodium)

`pubkey/crypto_box.hpp`: the public-key authenticated encryption of NaCl and libsodium
(`crypto_box_curve25519xsalsa20poly1305`) and its sealed boxes, on X25519, HSalsa20 and the secretbox
(`xsalsa20_poly1305`, see the stream ciphers).

```cpp
#include "dataforge/pubkey/crypto_box.hpp"

auto c = crypto_box_easy(message, nonce24, bob_pk, alice_sk);   // tag || ciphertext, 16 + n bytes
auto m = crypto_box_open_easy(c, nonce24, alice_pk, bob_sk);    // throws if it does not verify
auto k = crypto_box_beforenm(bob_pk, alice_sk);                 // the shared key, the same on both sides:
int8 | xsalsa20_poly1305(k, nonce24) / int8                     // the same box as a stream
auto s = crypto_box_seal(message, bob_pk);                      // anonymous: epk || box, 48 + n bytes
auto m2 = crypto_box_seal_open(s, bob_pk, bob_sk);
auto sk = crypto_box_seed_keypair(seed32);                      // SHA-512(seed)[0..32), as libsodium
```

The shared key is HSalsa20(X25519(sk, pk), 0^16). A sealed box uses an ephemeral key pair and the nonce
BLAKE2b-192(epk || pk). The nonce of `crypto_box_easy` must not repeat for a pair of keys. Errors:
`crypto_box: authentication failed` (`std::runtime_error`), `crypto_box: wrong nonce size, 24 bytes expected`,
`crypto_box: the box is shorter than its tag (16 bytes)`, `crypto_box: the sealed box is shorter than 48 bytes`,
`crypto_box: wrong seed size, 32 bytes expected` (`std::invalid_argument`), and the errors of X25519.

---

## Public key: ECDSA, ECDH

`pubkey/ecdsa.hpp`: ECDSA (FIPS 186-5, SEC 1) and ECDH (SEC 1) over the curves `ec_p224`, `ec_p256`, `ec_p384`,
`ec_p521` (NIST), `ec_secp256k1`, `ec_brainpool_p256r1`, `ec_brainpool_p384r1`, `ec_brainpool_p512r1`
(RFC 5639). The curve is the first argument; the hash is any hash quark of the library (include its
header; SHAKE is refused). A private key is big-endian, the size of n (66 bytes for P-521).

```cpp
#include "dataforge/hashes/sha2.hpp"
#include "dataforge/pubkey/ecdsa.hpp"

auto priv = ec_generate_private_key(ec_p256);           // 32 bytes
auto pub = ec_public_key(ec_p256, priv);                // 04 || x || y, 65 bytes
auto pubc = ec_public_key(ec_p256, priv, true);         // 02 / 03 || x, 33 bytes
std::vector<unsigned char> sig;
(quark_push_iterator{ int8 | ecdsa_sign(ec_p256, priv, sha256), std::back_inserter(sig) } << message).finish(); // DER
bool ok = ecdsa_verify_message(ec_p256, pub, message, sig, sha256);
auto secret = ecdh(ec_p256, priv, peer_pub);            // the x-coordinate, 32 bytes
```

| Function | Output |
|---|---|
| `ec_generate_private_key(curve, rng = {})` | a random scalar in [1, n - 1] |
| `ec_public_key(curve, priv, compressed = false)` | d G: `04 \|\| x \|\| y` or `02 / 03 \|\| x` |
| `ecdh(curve, priv, peer_public)` | the x-coordinate of d Q (the size of p); hash it (HKDF) before using it as a key |
| `int8 \| ecdsa_sign(curve, priv, hash, format = der, rng = {})` | `der` (SEQUENCE { r INTEGER, s INTEGER }: X.509, TLS, OpenSSL) or `raw` (r \|\| s, the size of n each: IEEE P1363, JWS, COSE); the message is hashed as a stream |
| `int8 \| ecdsa_verify(curve, pub, signature, hash, format = der)` | nothing; `ecdsa: signature verification failed` in `finish()` |
| `ecdsa_sign_message`, `ecdsa_verify_message` (-> `bool`) | the same as functions |
| `ecdsa_sign_digest(curve, priv, digest, hash, format = der, rng = {})`, `ecdsa_verify_digest(curve, pub, digest, signature, format = der)` | a digest computed elsewhere (the hash is still given to sign: it makes the k of RFC 6979) |

k is deterministic (RFC 6979: HMAC with the signature's hash over the key and the digest; the same
key and message give the same signature) unless a `pubkey_random` is given, then k is random. A
public key is read as `04 || x || y`, `02 / 03 || x` or `x || y` and must be on the curve (all the
curves have the cofactor 1). The signature is not normalized to a low s (as Bitcoin wants): s and
n - s both verify. Over the same Montgomery field arithmetic as SM2 (Jacobian coordinates, the a = -3
doubling for the NIST curves, both limb types). Not constant-time: the arithmetic is written for
correctness, not hardened against timing or other side channels.

---

## Public key: GOST R 34.10-2012, GOST R 34.10-2001

`pubkey/gost3410.hpp`: the signature of GOST R 34.10-2012 (RFC 7091) with GOST R 34.11-2012
(Streebog-256 for the 256-bit curves, Streebog-512 for the 512-bit ones) and the key agreement
VKO_GOSTR3410_2012_256 / _512 (RFC 7836). The curves, by their TC26 names:

| Tag | Parameter set |
|---|---|
| `gost_256_a` | id-tc26-gost-3410-12-256-paramSetA (a twisted Edwards curve in the Weierstrass form, cofactor 4) |
| `gost_256_b`, `gost_256_c`, `gost_256_d` | paramSetB, C, D = CryptoPro A, B, C of GOST R 34.10-2001 (RFC 4357) |
| `gost_512_a`, `gost_512_b`, `gost_512_c` | id-tc26-gost-3410-12-512-paramSetA, B, C (C: twisted Edwards, cofactor 4) |
| `gost_256_test`, `gost_512_test` | the examples of the standard (RFC 7091, RFC 9215); for tests only |
| `gost2001_a`, `gost2001_b`, `gost2001_c` | GOST R 34.10-2001 (RFC 5832) on CryptoPro A, B, C (XchA = A, XchB = C): the hash GOST R 34.11-94 with the CryptoPro parameters (`gost_cpro`), VKO_GOSTR3410_2001 (RFC 4357 5.2, 256 bits), the key OID id-GostR3410-2001 |

```cpp
#include "dataforge/pubkey/gost3410.hpp"

auto priv = gost_generate_private_key(gost_256_a);      // 32 bytes, little-endian
auto pub = gost_public_key(gost_256_a, priv);           // LE(x) || LE(y), 64 bytes
std::vector<unsigned char> sig;
(quark_push_iterator{ int8 | gost_sign(gost_256_a, priv), std::back_inserter(sig) } << message).finish(); // BE(s) || BE(r)
bool ok = gost_verify_message(gost_256_a, pub, message, sig);
auto kek = gost_vko(gost_512_a, priv512, peer_pub512, ukm);  // 32 bytes; gost_vko(..., ukm, 512): 64 bytes
```

| Function | Output |
|---|---|
| `gost_generate_private_key(curve, rng = {})`, `gost_public_key(curve, priv)` | a random d in [1, q - 1] (little-endian); d P as LE(x) \|\| LE(y) |
| `int8 \| gost_sign(curve, priv, format = s_r, rng = {})`, `int8 \| gost_verify(curve, pub, signature, format = s_r)` | BE(s) \|\| BE(r) (RFC 9215: X.509, CMS) or `gost_signature_format::r_s` (BE(r) \|\| BE(s), the vector R \|\| S of the standard); the message is hashed as a stream |
| `gost_sign_message`, `gost_verify_message` (-> `bool`), `gost_sign_digest`, `gost_verify_digest` | the same as functions; the digest is read as a little-endian number (e) |
| `gost_vko(curve, priv, peer_public, ukm, out_bits = 256)` | KEK = Streebog(K), K = (m / q UKM d) Q as LE(x) \|\| LE(y); the UKM is a little-endian number (empty: 1) |
| `gost_keg(curve, priv, peer_public, ukm32)` | KEG (R 1323565.1.020-2018; RFC 9189, RFC 9337), 64 bytes: the 512-bit curves VKO-512 with the UKM of the first 16 bytes (read big-endian), the 256-bit ones KDF_TREE_GOSTR3411_2012_256(VKO-256, "kdf tree", bytes 16..23, 64 bytes); a zero UKM as gost-engine |

The byte orders are those of RFC 9215 and the GOST libraries (OpenSSL gost-engine, CryptoPro): keys
little-endian, the digest read as a little-endian number, the signature BE(s) || BE(r). A public key
`04 || BE(x) || BE(y)` is read too; on the cofactor-4 curves it must be in the subgroup of order q.
k is random, as the standard has it. Over the same arithmetic as ECDSA; not constant-time. The 2001 tags use
the same functions: `gost_sign(gost2001_a, priv)`, `gost_vko(gost2001_a, priv, peer, ukm)` (GOST R 34.11-94 of K).

---

## Public key: key formats (PKCS#8, SubjectPublicKeyInfo, PEM)

`pubkey/keys.hpp`: the keys of the public-key headers in the standard containers, in DER or PEM
(RFC 7468): PKCS#8 (RFC 5208, RFC 5958) for private keys, SubjectPublicKeyInfo (RFC 5280) for public
keys, the ECPrivateKey of SEC 1 (RFC 5915), the RSAPrivateKey and RSAPublicKey of PKCS#1 (RFC 8017). The
key type is the first argument: `x25519_key`, `x448_key`, `ed25519_key`, `ed448_key`, `sm2_key`, `rsa_key`,
`ml_kem_512`, `ml_kem_768`, `ml_kem_1024`, `ml_dsa_44`, `ml_dsa_65`, `ml_dsa_87`, the 12 sets of SLH-DSA
(`slh_dsa_sha2_128s` ... `slh_dsa_shake_256f`), `xwing_key`, a curve of ECDSA (`ec_p256`, ...)
or of GOST (`gost_256_a`, ...). The keys go in and come out in the form
the functions of the type take and give (the raw bytes of RFC 7748 / 8032, big-endian EC scalars and
`04 || x || y`, little-endian GOST keys, the DER of PKCS#1 for RSA). The header is C++20 and needs no
arithmetic of RSA: the RSA keys are DER structures already.

```cpp
#include "dataforge/pubkey/keys.hpp"

std::string pem = private_key_to_pem(ed25519_key, priv);        // -----BEGIN PRIVATE KEY-----
auto priv2 = private_key_from_pem(ed25519_key, pem);            // throws if it is another key type
std::string pub_pem = public_key_to_pem(ec_p256, pub);          // -----BEGIN PUBLIC KEY-----
auto sec1 = ec_private_key_to_pem(ec_p256, ec_priv);            // -----BEGIN EC PRIVATE KEY-----
key_info k = read_private_key(pem_decode(text, "PRIVATE KEY")); // any type: k.algorithm == "p256",
                                                                // k.private_key, k.public_key
```

| Function | Output |
|---|---|
| `private_key_to_der(type, priv)`, `private_key_to_pem(type, priv)` | PKCS#8 PrivateKeyInfo, `PRIVATE KEY` |
| `public_key_to_der(type, pub)`, `public_key_to_pem(type, pub)` | SubjectPublicKeyInfo, `PUBLIC KEY` |
| `ec_private_key_to_der(type, priv)`, `ec_private_key_to_pem(type, priv)` | the EC types and SM2: ECPrivateKey with the curve and the public key, `EC PRIVATE KEY` |
| `rsa_private_key_to_pem(priv)`, `rsa_public_key_to_pem(pub)` | PKCS#1: `RSA PRIVATE KEY`, `RSA PUBLIC KEY` (the DER is the key itself) |
| `private_key_from_der(type, der)`, `private_key_from_pem(type, text)` | the private key; the EC types also take an ECPrivateKey (`EC PRIVATE KEY`; SM2: `SM2 PRIVATE KEY` as OpenSSL 3 labels it), RSA an RSAPrivateKey (`RSA PRIVATE KEY`) |
| `public_key_from_der(type, der)`, `public_key_from_pem(type, text)` | the public key; RSA also takes an RSAPublicKey (`RSA PUBLIC KEY`) |
| `read_private_key(der)`, `read_public_key(der)` | `key_info { algorithm, private_key, public_key, parameters }` of any of the types (also a bare RSAPrivateKey or RSAPublicKey, the `DSA PRIVATE KEY` of OpenSSL); the public key of a private one is computed, except for DSA and DH (`"dsa"`, `"dh"`, `"dhx"`), whose keys need their parameters (`parameters`, DER) and the arithmetic of `dsa.hpp` / `dh.hpp` |
| `pem_encode(label, der)`, `pem_decode(text, label)`, `pem_decode_all(text)` (`pubkey/pem.hpp`) | PEM: lines of 64 characters; the text around the blocks and CR LF are skipped |

The keys are written as OpenSSL 3 writes them (the same bytes): PKCS#8 version 0; RFC 8410 for X25519,
X448, Ed25519, Ed448; the EC curves (RFC 5480) as id-ecPublicKey with the OID of the named curve, the
ECPrivateKey inside PKCS#8 with the public key and without the curve; SM2 as an EC curve
(1.2.156.10197.1.301). GOST (RFC 9215): the key OID of 256 or 512 bits with the parameter set;
`gost_256_b`, `_c`, `_d` are written as CryptoPro-A, -B, -C with the Streebog-256 digest set (as
gost-engine writes them; RFC 9215 4.2 requires the digest set for them), the 512-bit sets without it;
the private key is the little-endian bytes as the content of the PKCS#8 OCTET STRING (as gost-engine
writes it). Read: PKCS#8 version 0 and 1 (a public key there must be that of the private key), the
TC26 B, C, D and XchA, XchB OIDs of the 256-bit sets, the Streebog digest sets, the GOST private key as
an OCTET STRING, an INTEGER or a masked key. RSA: rsaEncryption with NULL parameters (read also without
them), the RSAPrivateKey in the OCTET STRING of PKCS#8 and the RSAPublicKey in the BIT STRING; the values of
an RSAPrivateKey are checked against each other by `rsa.hpp` when it uses the key. Not supported: explicit
EC parameters (only named curves), BER (DER only), the multi-prime RSA keys (RSAPrivateKey version 1), the
RSASSA-PSS key type (1.2.840.113549.1.1.10). GOST R 34.10-2001 (`gost2001_a`, `_b`, `_c`): id-GostR3410-2001
(1.2.643.2.2.19) with the CryptoPro set and the GOST R 34.11-94 digest set, the keys as gost-engine writes them
(XchA and XchB are read as A and C). ML-KEM and ML-DSA
(draft-ietf-lamps-kyber-certificates, draft-ietf-lamps-dilithium-certificates): the OIDs of NIST without
parameters, the public key the bytes of the BIT STRING; the private key is written as `both` (SEQUENCE { seed,
expandedKey }, as OpenSSL 3.5 writes it) from a seed and as `expandedKey` from an expanded key, and read in the
three forms (`seed [0]` too); `both` must hold the expanded key of its seed.
SLH-DSA (draft-ietf-lamps-x509-slhdsa): the OIDs of NIST (2.16.840.1.101.3.4.3.20 to .31) without parameters, the
private key SK.seed || SK.prf || PK.seed || PK.root itself in the OCTET STRING of PKCS#8 and PK.seed || PK.root in
the BIT STRING, as OpenSSL 3.5 writes them; PK.root is not recomputed on reading (`slh_dsa_check_private_key`).

### Any key type at run time

`pubkey/any_key.hpp`: the same keys with the type known only at run time, by the name of `key_info::algorithm`
(for a tool that takes any key file): writing, generation, the components, the kind of a DER container.

```cpp
#include "dataforge/pubkey/any_key.hpp"

key_info k = read_private_key(der);                         // any type (keys.hpp)
auto pkcs8 = private_key_to_der(k);                         // PKCS#8, as OpenSSL 3 writes it
auto spki = public_key_to_der(k);                           // SubjectPublicKeyInfo; y computed for DSA and DH
auto trad = traditional_private_key_to_der(k);              // SEC 1, PKCS#1, the DSAPrivateKey of OpenSSL
std::string pem = pem_encode(traditional_pem_label(k), trad);
key_info g = generate_private_key("ml-dsa-65");             // the names of key_types()
key_info r = generate_private_key("rsa", { .bits = 3072, .progress = cb });
key_details d = describe_key(k);                            // d.display "RSA 2048 bits", d.bits, d.components
key_container c = detect_key_container(der);                // pkcs8, encrypted_pkcs8, spki, sec1, ...
```

| Function | Output |
|---|---|
| `key_types()` | `std::span<const key_type_info>`: `algorithm` (the name of `key_info::algorithm`), `display` (`"P-256"`, `"ML-DSA-65"`, ...), `family` (`"Montgomery"`, `"Edwards"`, `"EC"`, `"SM2"`, `"GOST"`, `"RSA"`, `"FFC"`, `"ML-KEM"`, `"ML-DSA"`, `"SLH-DSA"`, `"X-Wing"`, `"Composite"`) of every type the readers and writers know, in a stable order: those of `keys.hpp` and `dsa`, `dh`, `dhx` |
| `private_key_to_der(key_info)` | PKCS#8 of the private key |
| `public_key_to_der(key_info)` | SubjectPublicKeyInfo of the public key: the one of the `key_info`, or computed from the private key |
| `traditional_private_key_to_der(key_info)`, `traditional_pem_label(key_info)` | the ECPrivateKey of SEC 1 with the curve and the public key (the EC curves and SM2, `EC PRIVATE KEY`), the RSAPrivateKey (`RSA PRIVATE KEY`), the DSAPrivateKey of OpenSSL (`DSA PRIVATE KEY`); `std::invalid_argument` for the other types |
| `generate_private_key(algorithm, options = {})` | a new `key_info`: its private key as `read_private_key` gives it from the written PKCS#8, its public key, its parameters (DSA, DH) |
| `describe_key(key_info)` | `key_details { display, bits, components }`: the components `{ name, value, secret }`, the public ones first; the secret ones are wiped by the destructor |
| `detect_key_container(der)` | `key_container`: `pkcs8`, `encrypted_pkcs8`, `spki`, `sec1`, `pkcs1_private`, `pkcs1_public`, `dsa_traditional`, `dsa_params`, `dh_params`, `sm9`, `unknown` |

`key_generation_options`: `bits` (RSA: the modulus, 2048 by default; DSA: L, 2048 by default; DH: the group
ffdhe&lt;bits&gt; when none is named), `qbits` (DSA: N; by default 160 for L = 1024, 256 otherwise), `group` (DH:
`"ffdhe2048"` ... `"ffdhe8192"`; ffdhe2048 by default), `parameters` (DSA, DH, DHX: existing domain parameters in
DER; DSA without them generates new ones), `progress` (RSA, the DSA parameters, SLH-DSA, the composite types with
RSA; see [Progress](#progress-and-cancellation-of-the-long-operations)), `rng` (`pubkey_random`, the system
generator by default). A DH key of a group of RFC 7919 or of parameters with q = (p − 1) / 2 is written (and named)
`dh`, also when `dhx` is asked, as OpenSSL writes it.

The components: RSA `n`, `e`, `d`, `p`, `q`, `dp`, `dq`, `qinv`; the EC curves and SM2 `point` (04 ‖ x ‖ y) and
`d`; GOST `x`, `y`, `d` (big-endian numbers, not the little-endian key form); X25519, X448, Ed25519, Ed448 `pk`,
`sk`; DSA and DH `p`, `q` (if any), `g`, `y`, `x`; ML-KEM `ek`, `seed` (d ‖ z, if the key is one), `dk`; ML-DSA
`pk`, `seed` (if the key is one), `sk`; SLH-DSA `PK.seed`, `PK.root`, `SK.seed`, `SK.prf`; X-Wing `pk`, `seed`;
the composite types `ml_pk` (`ml_ek`), `trad_pk`, `ml_seed`, `trad_sk` (the parts in their composite forms).
`bits` is the size of the modulus (RSA, DSA, DH) or of the curve; 0 for the post-quantum and composite types. The
display: `"RSA 2048 bits"`, `"DSA 2048/256"`, `"DH ffdhe2048"` (`"DH 2048 bits"` for other parameters),
`"DH X9.42 2048/224"`, otherwise the `display` of the type.

`detect_key_container` looks at the structure only (the reader checks the values). Where two structures are the
same, it guesses: a SEQUENCE of two INTEGERs is an RSAPublicKey when both are odd (n, e), a DHParameter
otherwise; three INTEGERs are Dss-Parms when the second (q) has 160 to 256 bits and the third (g) more,
otherwise DH parameters. For PEM the label of `pem_decode_all` names the container.

RSA, DSA and DH compute with numetron and need C++23 (as `rsa.hpp`): without it the header is C++20, and the
generation of RSA, DSA, DH and of the composite types with RSA throws `std::invalid_argument`, as do the public
key and the traditional form of a DSA or DH private key without its public key (the PKCS#8 of OpenSSL carries
none); the rest works. The hybrid key exchanges of TLS (`hybrid_kem.hpp`) and SM9 (`sm9_keys.hpp`) have no
`key_info` and are not among the types.

### Public-key operations at run time

`pubkey/any_pubkey.hpp`: the operations of a `key_info` with its type known at run time: signatures as a stream,
encryption, key agreement, key encapsulation. The typed headers do the work; the results are theirs.

```cpp
#include "dataforge/pubkey/any_pubkey.hpp"

key_info k = read_private_key(der);
if (key_operations(k.algorithm) & unsigned(key_operation::sign)) {
    any_signer s = make_signer(k, { .hash = "sha384", .format = "raw" });
    for (auto piece : pieces) s.update(piece);             // any sizes; the message is not kept (see below)
    std::vector<unsigned char> sig = s.finish();
}
any_verifier v = make_verifier(pub, sig);                   // a public key, or a private one (its public key)
v.update(message);
v.finish();                                                 // signature_verification_failed if it does not match
auto c = public_encrypt(rsa_pub, msg, { .hash = "sha256" });  // OAEP
auto m = private_decrypt(rsa_priv, c, { .hash = "sha256" });
auto z = agree(my_key, peer_key, {});                       // the raw shared secret
kem_result r = encapsulate(ml_kem_pub);                     // r.secret (wiped by the destructor), r.ciphertext
auto ss = decapsulate(ml_kem_priv, r.ciphertext);
```

| Function | Output |
|---|---|
| `key_operations(algorithm)` | a mask of `key_operation`: `sign`, `verify`, `encrypt`, `decrypt`, `agree`, `encapsulate`, `decapsulate`; 0 for RSA, DSA, DH and the composite types with RSA without C++23 and numetron |
| `signature_hashes(algorithm, scheme = {})` | the hash names the signature takes: ECDSA, DSA, RSA `sha1`, `sha224`, `sha256`, `sha384`, `sha512`, `sha512-224`, `sha512-256`, `sha3-224` ... `sha3-512`; HashML-DSA and HashSLH-DSA (scheme `"hash"`) the same without `sha1`, with `shake128`, `shake256`; empty where the hash is fixed (EdDSA, GOST, SM2, ML-DSA, SLH-DSA, composite) |
| `default_signature_hash(algorithm)`, `default_signature_hash(key_info)` | P-224 `sha224`, P-256, secp256k1, brainpoolP256r1 `sha256`, P-384, brainpoolP384r1 `sha384`, P-521, brainpoolP512r1 `sha512`; RSA `sha256`; DSA `sha256` (of a key: by q, 160 bits `sha1`, 224 `sha224`); HashML-DSA `sha512`; HashSLH-DSA by the set (SHA2-128 `sha256`, SHA2-192/256 `sha512`, SHAKE-128 `shake128`, SHAKE-192/256 `shake256`); empty where the hash is fixed |
| `signer_collects_message(algorithm, options)` | true where the signer keeps the message until `finish()`: EdDSA pure and ctx (EdDSA reads the message twice), the SLH-DSA pure signature; the app may limit the input then. The verifications and the other signatures hash it as it comes (Ed25519ph and Ed448ph too) |
| `make_signer(private_key, signature_options)`, `make_verifier(key, signature, signature_options)` | `any_signer` (`update`, `finish` → the signature), `any_verifier` (`update`, `finish`); each is used once (`std::logic_error` after `finish`) |
| `public_encrypt(key, plaintext, encryption_options)`, `private_decrypt(private_key, ciphertext, encryption_options)` | RSA OAEP or PKCS#1 v1.5, SM2, X25519 (the sealed box of libsodium) |
| `max_plaintext_size(key, encryption_options)` | RSA OAEP: k − 2 hLen − 2, PKCS#1 v1.5: k − 11; `SIZE_MAX` for SM2 and the sealed box |
| `agree(private_key, peer, agreement_options)` | ECDH (the x-coordinate), X25519, X448, DH and DHX (the size of p; the peer must have the same p, g and q), GOST VKO (32 or 64 bytes); the peer a public key or a private one |
| `encapsulate(key, kem_options)`, `decapsulate(private_key, ciphertext, kem_options)`, `kem_ciphertext_size(key, kem_options)` | ML-KEM, X-Wing, the composite ML-KEM, RSA-KEM |

`signature_options`; what a type does not take must be left empty (`std::invalid_argument` otherwise):

| Field | Types | Values |
|---|---|---|
| `hash` | ECDSA, DSA, RSA, HashML-DSA, HashSLH-DSA | a name of `signature_hashes`; empty: `default_signature_hash` |
| `scheme` | RSA; EdDSA; ML-DSA, SLH-DSA | `"pkcs1"` (default) \| `"pss"`; `"pure"` (default) \| `"ctx"` \| `"ph"` (for Ed448 pure and ctx are the same: it always has a context); `"pure"` (default) \| `"hash"` |
| `format` | ECDSA, DSA, SM2; GOST | `"der"` (default) \| `"raw"` (r ‖ s); `"s_r"` (default, RFC 9215) \| `"r_s"` |
| `context` | Ed25519ctx, Ed25519ph, Ed448, ML-DSA, SLH-DSA, composite | at most 255 bytes |
| `id` | SM2 | none: `"1234567812345678"` (GM/T 0009, GmSSL); an empty span: the empty ID, the default of `openssl dgst` and `pkeyutl` 3.x |
| `salt_length` | PSS | `size_t(-1)`: the size of the digest (when verifying: any) |
| `deterministic` | ML-DSA, SLH-DSA, composite | the deterministic variant; ECDSA and DSA are always deterministic (RFC 6979), EdDSA and RSA PKCS#1 v1.5 are by nature and take it; GOST, SM2 and PSS (with a salt) are randomized and refuse it |
| `progress` | RSA, SLH-DSA, composite with RSA | see [Progress](#progress-and-cancellation-of-the-long-operations) |
| `rng` | | the randomness where the scheme needs it: hedged ML-DSA and SLH-DSA, the PSS salt, the k of GOST and SM2; never the k of ECDSA and DSA |

`encryption_options`: `scheme` (RSA `"oaep"` (default) | `"pkcs1"`; SM2 `"c1c3c2"` (default) | `"c1c2c3"` | `"der"`
(GM/T 0009, as OpenSSL); X25519 `"sealed-box"` (default)), `hash` and `mgf1_hash` (OAEP: SHA-1, SHA-2, SHA-3;
`sha256` by default, MGF1 with the hash unless given), `label` (OAEP), `progress` (the RSA decryption), `rng`.
`agreement_options`: `ukm` and `variant` (`"vko256"` (default) | `"vko512"`; the GOST R 34.10-2001 keys: vko256
only), GOST only. `kem_options`: `hash` (RSA-KEM: the hash of KDF3, `sha256` by default), `key_length` (RSA-KEM:
the secret, 32 bytes by default), `progress` (the decapsulation of RSA-KEM and of the composite types with RSA),
`rng`.

The errors: a wrong key, a key of a type without the operation, wrong options throw `std::invalid_argument`; a
signature that does not match throws `signature_verification_failed` (a `std::runtime_error`, thrown by the typed
verifications too): also a signature that cannot be one of the key by its size or its encoding, possibly at
`make_verifier` already. A ciphertext that does not decrypt throws `std::runtime_error`; ML-KEM, X-Wing and the
composite ML-KEM give the pseudo-random secret of the implicit rejection instead. SM2 keys are refused by `agree`
(their key exchange is the interactive protocol of `sm2.hpp`). Checked against OpenSSL 3.5 (its signatures,
ciphertexts, shared secrets and ML-KEM ciphertexts, and ours by it) and gost-engine 3.0.2 (signatures, VKO).

### Encrypted private keys (PBES2, PBES1, PKCS#12)

`pubkey/encrypted_key.hpp`: EncryptedPrivateKeyInfo (RFC 5958), `ENCRYPTED PRIVATE KEY`, as
`openssl pkcs8 -topk8` writes it:

- PBES2 (RFC 8018): the key from the password by PBKDF2 (HMAC with SHA-1, SHA-224, SHA-256, SHA-384,
  SHA-512, SM3, Streebog-512) or scrypt (RFC 7914); AES-128/192/256-CBC, SM4-CBC, DES-EDE3-CBC,
  DES-CBC, or the GOST schemes of RFC 9337: Kuznyechik and Magma in CTR-ACPKM, with or without OMAC
  (`-v2 sm4-cbc -v2prf hmacWithSM3`; gost-engine: `-v2 kuznyechik-ctr-acpkm -v2prf
  id-tc26-hmac-gost-3411-2012-512`);
- PBES1 (RFC 8018 section 6.1: MD2, MD5 or SHA-1 with DES-CBC or RC2-CBC of 64 bits) and the PBE of
  PKCS#12 (RFC 7292 appendix C: SHA-1 with Triple DES of 3 or 2 keys, RC2-CBC of 128 or 40 bits, RC4 of
  128 or 40 bits), for old files (`-v1 PBE-SHA1-3DES`, ...). They are weak: read them, write them for
  old software only.

```cpp
#include "dataforge/pubkey/encrypted_key.hpp"

std::string pem = private_key_to_pem(ec_p256, priv, "password"sv);   // PBKDF2-HMAC-SHA256, 600000, AES-256-CBC
std::string pem2 = private_key_to_pem(ec_p256, priv, "password"sv, { .kdf = pbes2_kdf::scrypt });
auto priv2 = private_key_from_pem(ec_p256, pem, "password"sv);       // also takes a key without encryption
auto pkcs8 = decrypt_private_key(encrypted_der, "password"sv);       // PKCS#8 DER of any type
```

| Function | Output |
|---|---|
| `encrypt_private_key(pkcs8_der, password, options = {})` | EncryptedPrivateKeyInfo (DER) |
| `decrypt_private_key(der, password, limits = {})` | PKCS#8 PrivateKeyInfo (DER) |
| `private_key_to_pem(type, priv, password, options = {})` | `ENCRYPTED PRIVATE KEY` |
| `private_key_from_pem(type, text, password, limits = {})` | the private key of the first `ENCRYPTED PRIVATE KEY` block, or of a key without encryption |
| `read_encrypted_key_scheme(der, limits = {})` | `encrypted_key_scheme { options, salt, iv }` without the password: `options` as `encrypt_private_key` takes them (`kdf`, `prf`, `cipher`, `iterations`, `scrypt_n`, `scrypt_r`, `scrypt_p`; or `legacy` and `iterations`), the salt, the IV (the UKM of the GOST schemes; empty for PBES1 and PKCS#12). Checked as `decrypt_private_key` checks them, `pbes2_limits` too; nothing is decrypted. Written again with these options and the same salt and IV, the file is the same |

`pbes2_options`: `kdf` (`pbes2_kdf::pbkdf2`, `scrypt`), `iterations` (600000; also of PBES1 and
PKCS#12), `prf` (`pbes2_prf::hmac_sha256`; also `hmac_sha1`, `hmac_sha224`, `hmac_sha384`, `hmac_sha512`,
`hmac_sm3`, `hmac_streebog512`, `hmac_sm3_gmssl`: HMAC-SM3 under the OID 1.2.156.10197.1.401.2 of GmSSL), `scrypt_n`, `scrypt_r`, `scrypt_p` (2^17, 8, 1), `cipher`
(`pbes2_cipher::aes256_cbc`; also `aes128_cbc`, `aes192_cbc`, `sm4_cbc`, `des_ede3_cbc`, `des_cbc`,
`kuznyechik_ctr_acpkm`, `kuznyechik_ctr_acpkm_omac`, `magma_ctr_acpkm`, `magma_ctr_acpkm_omac`), `legacy`
(`pbe_legacy::none`; else that old scheme: `md2_des`, `md5_des`, `sha1_des`, `md2_rc2`, `md5_rc2`,
`sha1_rc2`, `sha1_rc4_128`, `sha1_rc4_40`, `sha1_3des`, `sha1_2des`, `sha1_rc2_128`, `sha1_rc2_40`),
`rng` (the salt of 16 bytes, 8 for the old schemes, and the IV or the UKM).

```cpp
// RFC 9337: PBKDF2 with HMAC-Streebog-512, Kuznyechik in CTR-ACPKM with OMAC
auto der = encrypt_private_key(pkcs8, "password"sv, { .prf = pbes2_prf::hmac_streebog512,
                                                      .cipher = pbes2_cipher::kuznyechik_ctr_acpkm_omac });
// an old file for old software: the PBE of PKCS#12 with Triple DES
auto old = encrypt_private_key(pkcs8, "password"sv, { .iterations = 2048, .legacy = pbe_legacy::sha1_3des });
```

The GOST schemes take a UKM of 16 (Kuznyechik) or 12 (Magma) bytes: the IV is its first 8 or 4
bytes; with OMAC, K1 ‖ K2 = KDF_TREE_GOSTR3411_2012_256(key, "kdf tree", the last 8 bytes) and the
key followed by its OMAC under K2 is encrypted under K1. CTR-ACPKM changes its key after each
4096 bytes (Kuznyechik) or 1024 bytes (Magma), as gost-engine does. The password of PKCS#12 is
taken as UTF-8 and converted to the BMPString of the standard, as OpenSSL 3 does. The work a file asks
for is that of its parameters: `pbes2_limits` caps the iterations (10^7) and the memory of scrypt
(1 GiB) before the derivation. A wrong password gives `encrypted key: wrong password or damaged
data` (the padding, the MAC or the structure of the decrypted key does not hold). Not supported: the
old `Proc-Type: 4,ENCRYPTED` PEM of OpenSSL. gost-engine 3.0.2 writes the OMAC schemes without the
MAC and cannot read them back, so these are checked against RFC 9337 only.

## Public key: RSA

`pubkey/rsa.hpp`: RSA (RFC 8017, FIPS 186-5): signatures with PKCS#1 v1.5 and PSS, encryption with OAEP
and PKCS#1 v1.5, key generation. **It needs C++23 and [numetron](https://github.com/apotocki/numetron)**,
whose arbitrary-precision integers it computes with (`numetron/modular.hpp`: Montgomery exponentiation,
the modular inverse, Miller-Rabin); the rest of the library stays C++20 and does not need them. With otok,
numetron is a dependency of the project (its library, with the x86-64 assembly kernels, defines
`NUMETRON_COMPILED` and `NUMETRON_BACKEND_ASM` for the code that uses it). The keys are the DER of PKCS#1:
the private key an RSAPrivateKey, the public key an RSAPublicKey; `keys.hpp` puts them into PKCS#8 and
SubjectPublicKeyInfo (key type `rsa_key`).

```cpp
#include "dataforge/hashes/sha2.hpp"
#include "dataforge/pubkey/rsa.hpp"

auto priv = rsa_generate_private_key(3072);              // RSAPrivateKey, e = 65537
auto pub = rsa_public_key(priv);                         // RSAPublicKey
std::vector<unsigned char> sig;
(quark_push_iterator{ int8 | rsa_sign(priv, sha256), std::back_inserter(sig) } << message).finish(); // PKCS#1 v1.5
bool ok = rsa_verify_message(pub, message, sig, sha256);
auto pss_sig = rsa_sign_message(priv, message, sha256, { rsa_signature_scheme::pss });
auto c = rsa_encrypt(pub, secret, rsa_oaep(sha256));     // OAEP: SHA-256, MGF1-SHA-256, no label
auto m = rsa_decrypt(priv, c, rsa_oaep(sha256));
```

| Function | Output |
|---|---|
| `rsa_generate_private_key(bits = 3072, rng = {}, e = 65537)` | an RSAPrivateKey: n of exactly `bits` bits (at least 512) |
| `rsa_public_key(priv)`, `rsa_key_bits(key)` | the RSAPublicKey of a private key; the size of n in bits |
| `rsa_private_key_components(priv)`, `rsa_private_key_from_components(c, rng = {})` | `rsa_key_components { n, e, d, p, q, dp, dq, qinv }` (big-endian); from n, e, d and optionally p, q (otherwise found from n, e, d, SP 800-56B C.2), the CRT values computed |
| `rsa_public_key_components(pub)`, `rsa_public_key_from_components(n, e)` | n and e; an RSAPublicKey |
| `int8 \| rsa_sign(priv, hash, options = {}, rng = {})`, `int8 \| rsa_verify(pub, signature, hash, options = {})` | the signature (the size of n); nothing, `rsa: signature verification failed` in `finish()`; the message is hashed as a stream |
| `rsa_sign_message`, `rsa_verify_message` (-> `bool`), `rsa_sign_digest(priv, digest, hash, ...)`, `rsa_verify_digest(pub, digest, signature, hash, ...)` | the same as functions; a digest computed elsewhere |
| `rsa_encrypt(pub, msg, padding, rng = {})`, `rsa_decrypt(priv, ciphertext, padding)` | `rsa_oaep(hash, label = {})`, `rsa_oaep(hash, mgf1_hash, label)` or `rsa_pkcs1_v15_encryption`; at most k - 2 hLen - 2 (OAEP) or k - 11 bytes |
| `rsa_kem_encapsulate(pub, hash, size, kdf = rsa_kem_kdf::kdf3, rng = {})`, `rsa_kem_decapsulate(priv, ciphertext, hash, size, kdf = kdf3)` | RSA-KEM (ISO/IEC 18033-2, RFC 9690; `rsa_kem_kdf::kdf2` for RFC 5990): z random below n, the ciphertext z^e mod n of the size of n, the shared secret KDF(Z, size); `rsa_kem_encapsulation { shared_secret, ciphertext }` |

`rsa_signature_options`: `scheme` (`rsa_signature_scheme::pkcs1_v15`, `pss`) and `salt_length` for PSS:
`rsa_pss_salt_default` (as long as the digest when signing; any length when verifying, read from the
signature), `rsa_pss_salt_max` (the largest the key allows) or a number of bytes. MGF1 of PSS takes the hash
of the signature. PKCS#1 v1.5 signatures take MD5, SHA-1, SHA-2 (also SHA-512/224, SHA-512/256) and SHA-3,
which have a DigestInfo OID; a DigestInfo without the NULL parameters verifies too (RFC 8017 9.2, note 2).
PSS takes any hash quark (SHAKE is refused). The private operation uses the CRT and checks its result with
the public exponent before it is returned (a fault would give away the factors). The generated keys are
those of FIPS 186-5 A.1.3 with random probable primes: p and q of half the size with the two top bits set,
gcd(e, p - 1) = 1, Miller-Rabin rounds of FIPS 186-4 table C.2 after trial division, |p - q| >
2^(bits/2 - 100), d = e^-1 mod lcm(p - 1, q - 1) > 2^(bits/2), p > q. A failed decryption is `rsa:
decryption error` whatever went wrong (the padding, the label, the size).

Not constant-time: the arithmetic is written for correctness, not hardened against timing or other side
channels, and the big integers of a key are not wiped from memory (the DER bytes the functions take and
give are the caller's). PKCS#1 v1.5 encryption is open to Bleichenbacher's attack when the errors of its
decryption can be observed: use OAEP for new designs. Not supported: multi-prime keys, the RSASSA-PSS key
type, RSA-KEM, raw RSA without padding.

## Public key: DSA

`pubkey/dsa.hpp`: DSA (FIPS 186-4) with the deterministic k of RFC 6979 or a random one. Like `rsa.hpp` it
**needs C++23 and numetron**. FIPS 186-5 no longer approves DSA for new signatures: it is here to verify
and make the signatures of existing systems. The domain parameters `dsa_params { p, q, g }` are given to
every function; the private key is big-endian of the size of q, the public key of the size of p.

```cpp
#include "dataforge/hashes/sha2.hpp"
#include "dataforge/pubkey/dsa.hpp"

auto params = dsa_generate_params(2048, 256);
auto x = dsa_generate_private_key(params);
auto y = dsa_public_key(params, x);
auto sig = dsa_sign_message(params, x, message, sha256);           // DER; the same key and message: the same signature
bool ok = dsa_verify_message(params, y, message, sig, sha256);
std::string pem = dsa_private_key_to_pem(params, x);               // PKCS#8
dsa_key k = dsa_private_key_from_pem(pem);                         // { params, private_key, public_key }
```

| Function | Output |
|---|---|
| `dsa_generate_params(L = 2048, N = 256, rng = {})` | p of L bits, q of N bits: (1024, 160), (2048, 224), (2048, 256), (3072, 256); FIPS 186-4 A.1.1.2 (probable primes from a seed with SHA-256) and A.2.1 (g) |
| `dsa_generate_private_key(params, rng = {})`, `dsa_public_key(params, x)` | x in [1, q - 1]; y = g^x mod p |
| `int8 \| dsa_sign(params, x, hash, format = der, rng = {})`, `int8 \| dsa_verify(params, y, signature, hash, format = der)` | `dsa_signature_format::der` (SEQUENCE { r, s }) or `raw` (r \|\| s, the size of q each); nothing, `dsa: signature verification failed` in `finish()`; the message is hashed as a stream |
| `dsa_sign_message`, `dsa_verify_message` (-> `bool`), `dsa_sign_digest`, `dsa_verify_digest` | the same as functions; a digest computed elsewhere (the hash is still given to sign: it makes the k of RFC 6979) |
| `dsa_params_to_der` / `_pem`, `dsa_params_from_der` / `_pem` | Dss-Parms (RFC 3279), `DSA PARAMETERS` |
| `dsa_private_key_to_der(params, x)` / `_pem`, `dsa_private_key_to_traditional_pem(params, x)` | PKCS#8 (id-dsa, the INTEGER x), `PRIVATE KEY`; the DSAPrivateKey of OpenSSL, `DSA PRIVATE KEY` |
| `dsa_public_key_to_der(params, y)` / `_pem` | SubjectPublicKeyInfo (the INTEGER y), `PUBLIC KEY` |
| `dsa_private_key_from_der` / `_pem`, `dsa_public_key_from_der` / `_pem` | `dsa_key { params, private_key, public_key }`; a private key gives its public key too |

The digest is truncated to the size of q (its leftmost bits, as FIPS 186-4 and RFC 6979 say). The
parameters are checked (q divides p - 1, g has the order q) but p and q are not tested for primality;
the public key is checked (1 < y < p - 1, y^q = 1). Not constant-time.

---

## Public key: DH (finite field)

`pubkey/dh.hpp`: Diffie-Hellman over the groups of RFC 7919 (`dh_group::ffdhe2048` ... `ffdhe8192`) or
other domain parameters (PKCS#3, X9.42, SP 800-56A FFC). **C++23 and numetron**, as `rsa.hpp`. The
parameters `dh_params { p, g, q, length }` are given to every function: q is the order of g (empty if
unknown; the groups of RFC 7919 are recognized by p and get q = (p - 1) / 2), `length` the
privateValueLength of PKCS#3 in bits (0: none).

```cpp
#include "dataforge/pubkey/dh.hpp"

auto params = dh_group_params(dh_group::ffdhe3072);
auto x = dh_generate_private_key(params);                // 275 bits (RFC 7919 5.2)
auto y = dh_public_key(params, x);                       // the size of p
auto z = dh_shared_secret(params, x, peer_y);            // the size of p; hash it (HKDF) before using it as a key
std::string pem = dh_private_key_to_pem(params, x);
dh_key k = dh_private_key_from_pem(pem);                 // { params, private_key, public_key }
```

| Function | Output |
|---|---|
| `dh_group_params(group)` | p, g = 2, q of a group of RFC 7919 |
| `dh_generate_private_key(params, rng = {})` | of `length` bits if given, of the short exponent of RFC 7919 5.2 for its groups (225, 275, 325, 375, 400 bits, as OpenSSL), in [1, q - 1] with another q, of the bits of p - 1 otherwise |
| `dh_public_key(params, x)`, `dh_check_public_key(params, y)` | y = g^x mod p; whether 2 <= y <= p - 2 and, when q is known, y^q = 1 |
| `dh_shared_secret(params, x, peer_y)` | y^x mod p with the leading zeros kept (SP 800-56A, RFC 7919); the peer's key is checked as above |
| `dh_params_to_der` / `_pem`, `dh_params_from_der(der, x942 = false)` / `dh_params_from_pem` | DHParameter of PKCS#3 (`DH PARAMETERS`: p, g, the privateValueLength) or DomainParameters of X9.42 (`X9.42 DH PARAMETERS`: p, g, q; j and the validation parameters are read and dropped) |
| `dh_private_key_to_der(params, x)` / `_pem`, `dh_public_key_to_der(params, y)` / `_pem` | PKCS#8, SubjectPublicKeyInfo |
| `dh_private_key_from_der` / `_pem`, `dh_public_key_from_der` / `_pem` | `dh_key { params, private_key, public_key }` |

Written as OpenSSL 3 writes them: dhKeyAgreement (PKCS#3: p, g) for the parameters without q or with
q = (p - 1) / 2 (the groups of RFC 7919), dhpublicnumber (X9.42: p, g, q) for the others; the keys without
the privateValueLength. The primality of p and q is not tested. Not supported: the generation of DH
parameters (use the groups of RFC 7919, or the parameters of `dsa_generate_params` as an X9.42 domain),
the KDFs of X9.42. Not constant-time.

## Public key: ML-KEM, ML-DSA (post-quantum)

`pubkey/ml_kem.hpp` and `pubkey/ml_dsa.hpp`: the module-lattice key encapsulation of FIPS 203 (`ml_kem_512`,
`ml_kem_768`, `ml_kem_1024`) and the signature of FIPS 204 (`ml_dsa_44`, `ml_dsa_65`, `ml_dsa_87`). C++20, no
other library: their arithmetic is small (polynomials of 256 coefficients modulo 3329 and 8380417) and their
hashes are SHA-3 and SHAKE. A private key is taken as the seed (ML-KEM: d || z, 64 bytes; ML-DSA: xi, 32 bytes;
the form of the key formats, `keys.hpp`) or as the expanded key of the standard.

```cpp
#include "dataforge/pubkey/ml_kem.hpp"
#include "dataforge/pubkey/ml_dsa.hpp"

auto kp = ml_kem_generate_private_key(ml_kem_768);              // 64 bytes
auto ek = ml_kem_public_key(ml_kem_768, kp);                    // 1184 bytes
auto [secret, ct] = ml_kem_encapsulate(ml_kem_768, ek);         // 32 bytes, 1088 bytes
auto secret2 = ml_kem_decapsulate(ml_kem_768, kp, ct);          // the same 32 bytes

auto sp = ml_dsa_generate_private_key(ml_dsa_65);               // 32 bytes
auto pk = ml_dsa_public_key(ml_dsa_65, sp);                     // 1952 bytes
std::vector<unsigned char> sig;
(quark_push_iterator{ int8 | ml_dsa_sign(ml_dsa_65, sp), std::back_inserter(sig) } << message).finish(); // 3309 bytes
bool ok = ml_dsa_verify_message(ml_dsa_65, pk, message, sig);
auto sig2 = ml_dsa_sign_message(ml_dsa_65, sp, message, { .context = ctx, .deterministic = true });
auto sig3 = hash_ml_dsa_sign_message(ml_dsa_65, sp, message, sha512);   // HashML-DSA
```

| Function | Output |
|---|---|
| `ml_kem_generate_private_key(set, rng = {})`, `ml_kem_public_key(set, priv)`, `ml_kem_expanded_private_key(set, priv)` | the seed; the encapsulation key ek; the decapsulation key dk |
| `ml_kem_encapsulate(set, ek, rng = {})` | `ml_kem_encapsulation { shared_secret, ciphertext }` |
| `ml_kem_decapsulate(set, priv, ciphertext)` | the shared secret (32 bytes); a ciphertext that does not decrypt gives the implicit rejection value of the standard, not an error |
| `ml_kem_check_public_key(set, ek)`, `ml_kem_check_private_key(set, dk)` | the checks of FIPS 203 7.2 (size, modulus) and 7.3 (size, hash); made before every encapsulation and decapsulation too |
| `ml_dsa_generate_private_key(set, rng = {})`, `ml_dsa_public_key(set, priv)`, `ml_dsa_expanded_private_key(set, priv)` | the seed; the public key (of the seed or of the expanded key); the expanded private key |
| `int8 \| ml_dsa_sign(set, priv, options = {}, rng = {})`, `int8 \| ml_dsa_verify(set, pub, signature, options = {})` | ML-DSA (the pure signature with a context): the message as a stream; nothing, `ml-dsa: signature verification failed` in `finish()` |
| `ml_dsa_sign_message`, `ml_dsa_verify_message` (-> `bool`) | the same as functions |
| `int8 \| hash_ml_dsa_sign(set, priv, hash, ...)`, `hash_ml_dsa_verify`, `hash_ml_dsa_sign_message`, `hash_ml_dsa_verify_message`, `hash_ml_dsa_sign_digest`, `hash_ml_dsa_verify_digest` | HashML-DSA: PH(M) with SHA-224 ... SHA-512, SHA-512/224, SHA-512/256, SHA3-224 ... SHA3-512, SHAKE128 (`shake_128(256)`) or SHAKE256 (`shake_256(512)`), the OID of the hash in M' |

`ml_dsa_options`: `context` (at most 255 bytes) and `deterministic` (rnd = 0^32; otherwise the signature is
hedged: rnd is 32 random bytes from `rng`, so each signature differs and all verify). The internal functions
of FIPS 204 (`Sign_internal` with M' or an external mu) are in `ml_dsa_detail` (the tests use them for the
vectors of NIST). Not constant-time: the arithmetic is written for correctness, not hardened against timing or
other side channels (the rejection loops, the comparisons and the hint counts depend on the secrets).

## Public key: SLH-DSA (post-quantum, hash-based)

`pubkey/slh_dsa.hpp`: the stateless hash-based signature of FIPS 205 in its 12 parameter sets, `slh_dsa_sha2_128s`,
`slh_dsa_sha2_128f`, `slh_dsa_sha2_192s`, ..., `slh_dsa_shake_256f` (SHA2 or SHAKE; security category 1, 3 or 5; "s"
small and slow to sign, "f" fast and large). C++20, no other library: it needs only SHA-256, SHA-512, HMAC and
SHAKE256. The private key is SK.seed || SK.prf || PK.seed || PK.root (4n bytes), the public key PK.seed || PK.root
(2n bytes).

```cpp
#include "dataforge/pubkey/slh_dsa.hpp"

auto sk = slh_dsa_generate_private_key(slh_dsa_sha2_128f);      // 64 bytes
auto pk = slh_dsa_public_key(slh_dsa_sha2_128f, sk);            // 32 bytes
std::vector<unsigned char> sig;
(quark_push_iterator{ int8 | slh_dsa_sign(slh_dsa_sha2_128f, sk), std::back_inserter(sig) } << message).finish(); // 17088 bytes
bool ok = slh_dsa_verify_message(slh_dsa_sha2_128f, pk, message, sig);
auto sig2 = slh_dsa_sign_message(slh_dsa_sha2_128f, sk, message, { .context = ctx, .deterministic = true });
auto sig3 = hash_slh_dsa_sign_message(slh_dsa_sha2_128f, sk, message, sha256);   // HashSLH-DSA
```

| Function | Output |
|---|---|
| `slh_dsa_generate_private_key(set, rng = {})`, `slh_dsa_private_key(set, sk_seed, sk_prf, pk_seed)` | the private key of random seeds, of given seeds (`slh_keygen_internal`) |
| `slh_dsa_public_key(set, priv)`, `slh_dsa_check_private_key(set, priv)` | PK.seed \|\| PK.root; the size and PK.root recomputed from the seeds (the cost of a key generation) |
| `int8 \| slh_dsa_sign(set, priv, options = {}, rng = {})`, `int8 \| slh_dsa_verify(set, pub, signature, options = {})` | SLH-DSA (the pure signature with a context); nothing, `slh-dsa: signature verification failed` in `finish()` |
| `slh_dsa_sign_message`, `slh_dsa_verify_message` (-> `bool`) | the same as functions |
| `int8 \| hash_slh_dsa_sign(set, priv, hash, ...)`, `hash_slh_dsa_verify`, `hash_slh_dsa_sign_message`, `hash_slh_dsa_verify_message`, `hash_slh_dsa_sign_digest`, `hash_slh_dsa_verify_digest` | HashSLH-DSA: PH(M) with the hashes of HashML-DSA (SHA-2, SHA-3, SHAKE128 of 256 bits, SHAKE256 of 512 bits) |

The signature reads the message twice (R = PRF_msg(SK.prf, opt_rand, M) first, then H_msg(R, PK.seed, PK.root,
M)), so the `slh_dsa_sign` quark keeps the message until `finish()`; the verification (R is in the signature) and
HashSLH-DSA take it as a stream. `slh_dsa_options`: `context` (at most 255 bytes) and `deterministic` (opt_rand =
PK.seed; otherwise the signature is hedged: opt_rand is n random bytes from `rng`). The internal functions of FIPS
205 (`slh_sign_internal`, `slh_verify_internal` with M') are in `slh_dsa_detail`. A signature computes about
d * 2^h' WOTS+ keys: in a release build 5 to 25 milliseconds for the SHA2 "f" sets, 0.1 to 0.25 s for the SHA2 "s"
sets, several times that for SHAKE (Keccak in software, SHA-256 with the CPU instructions where there are); the
verification takes about a millisecond. Not constant-time: written for correctness, not hardened against timing or other side channels.

## Public key: hybrid key exchange (ECDHE + ML-KEM, TLS 1.3)

`pubkey/hybrid_kem.hpp`: the hybrid groups of TLS 1.3 (RFC 10024) as one KEM: `x25519_mlkem768`
(X25519MLKEM768, 0x11EC), `secp256r1_mlkem768` (SecP256r1MLKEM768, 0x11EB), `secp384r1_mlkem1024`
(SecP384r1MLKEM1024, 0x11ED), and `x448_mlkem1024` (X448MLKEM1024 of OpenSSL 3.5, not in the RFC). C++20, on
`ml_kem.hpp`, `curve25519.hpp`, `curve448.hpp` and `ecdsa.hpp`.

```cpp
#include "dataforge/pubkey/hybrid_kem.hpp"

auto priv = hybrid_kem_generate_private_key(x25519_mlkem768);     // 96 bytes
auto share = hybrid_kem_public_key(x25519_mlkem768, priv);        // the client's key_exchange, 1216 bytes
auto [secret, reply] = hybrid_kem_encapsulate(x25519_mlkem768, share); // 64 bytes; the server's key_exchange, 1120 bytes
auto secret2 = hybrid_kem_decapsulate(x25519_mlkem768, priv, reply);   // the same 64 bytes
```

| Group | Client share | Server share | Secret |
|---|---|---|---|
| `x25519_mlkem768` | ek (1184) \|\| X25519 (32) | ciphertext (1088) \|\| X25519 (32) | ML-KEM (32) \|\| X25519 (32) |
| `secp256r1_mlkem768` | point (65) \|\| ek (1184) | point (65) \|\| ciphertext (1088) | x-coordinate (32) \|\| ML-KEM (32) |
| `secp384r1_mlkem1024` | point (97) \|\| ek (1568) | point (97) \|\| ciphertext (1568) | x-coordinate (48) \|\| ML-KEM (32) |
| `x448_mlkem1024` | ek (1568) \|\| X448 (56) | ciphertext (1568) \|\| X448 (56) | ML-KEM (32) \|\| X448 (56) |

The points are uncompressed (`04 || x || y`). The private key holds the parts in the order of the group: the
ML-KEM key (the seed d || z, 64 bytes, as `hybrid_kem_generate_private_key` gives it, or the expanded dk) and the
X25519 / X448 key or the EC scalar. The checks of the RFC are made: the size of each share, the ML-KEM
encapsulation key (FIPS 203 7.2), the point on the curve, the all-zero X25519 / X448 secret (`std::runtime_error`);
the rest throws `std::invalid_argument`. Each group also has `tls_group`, its codepoint. Not constant-time.

### X-Wing

`pubkey/xwing.hpp`: X-Wing (draft-connolly-cfrg-xwing-kem-11), the hybrid KEM of X25519 and ML-KEM-768 with a
SHA3-256 combiner: `xwing_generate_private_key(rng = {})` (the 32-byte seed), `xwing_public_key(sk)` (pk_M || pk_X,
1216 bytes), `xwing_encapsulate(pk, rng = {})` (`xwing_encapsulation { shared_secret, ciphertext }`, 32 and 1120
bytes; eseed is 64 bytes of `rng`: m of ML-KEM, then the ephemeral X25519 key), `xwing_decapsulate(sk, ct)`. The
seed is expanded by SHAKE256 to d || z of ML-KEM-768 and the X25519 key; the secret is SHA3-256(ss_M || ss_X ||
ct_X || pk_X || `\.//^\`). The ML-KEM encapsulation key is checked; an all-zero X25519 secret throws (the draft
does not ask it). Key formats: `xwing_key` in `keys.hpp` (OID 1.3.6.1.4.1.62253.25722, the raw seed in PKCS#8, the
raw key in SPKI, as the draft's example).

## Public key: composite ML-DSA and ML-KEM (LAMPS)

`pubkey/composite.hpp`: the composite signatures of RFC 10073 (ML-DSA with RSA, ECDSA, Ed25519 or Ed448) and the
composite KEMs of draft-ietf-lamps-pq-composite-kem-24 (ML-KEM with RSA-OAEP, ECDH, X25519 or X448). Both parts
must hold: a signature verifies only if both signatures do, the secret depends on both secrets. The types with RSA
need C++23 and numetron (`rsa.hpp`); the others are C++20, and with C++20 an RSA type stops the compilation with a
`static_assert`. The key formats work for all types in C++20.

```cpp
#include "dataforge/pubkey/composite.hpp"

auto priv = composite_generate_private_key(mldsa65_ecdsa_p256_sha512);  // the ML-DSA seed || ECPrivateKey
auto pub = composite_public_key(mldsa65_ecdsa_p256_sha512, priv);       // the ML-DSA key || 04 || x || y
auto sig = composite_sign_message(mldsa65_ecdsa_p256_sha512, priv, msg, { .context = ctx });
bool ok = composite_verify_message(mldsa65_ecdsa_p256_sha512, pub, msg, sig, { .context = ctx });
int8 | composite_sign(mldsa65_ecdsa_p256_sha512, priv)                  // the message as a stream
int8 | composite_verify(mldsa65_ecdsa_p256_sha512, pub, sig)            // nothing; throws if wrong

auto dk = composite_generate_private_key(mlkem768_x25519_sha3_256);     // the ML-KEM seed d || z || the X25519 key
auto ek = composite_public_key(mlkem768_x25519_sha3_256, dk);
auto [secret, ct] = composite_kem_encapsulate(mlkem768_x25519_sha3_256, ek); // 32 bytes
auto secret2 = composite_kem_decapsulate(mlkem768_x25519_sha3_256, dk, ct);
```

| Signature | OID (1.3.6.1.5.5.7.6.) | Traditional part | PH |
|---|---|---|---|
| `mldsa44_rsa2048_pss_sha256` | 37 | RSA-2048, PSS with SHA-256 (salt 32) | SHA-256 |
| `mldsa44_rsa2048_pkcs15_sha256` | 38 | RSA-2048, PKCS#1 v1.5 with SHA-256 | SHA-256 |
| `mldsa44_ed25519_sha512` | 39 | Ed25519 | SHA-512 |
| `mldsa44_ecdsa_p256_sha256` | 40 | ECDSA P-256 with SHA-256 | SHA-256 |
| `mldsa65_rsa3072_pss_sha512` | 41 | RSA-3072, PSS with SHA-256 (salt 32) | SHA-512 |
| `mldsa65_rsa3072_pkcs15_sha512` | 42 | RSA-3072, PKCS#1 v1.5 with SHA-256 | SHA-512 |
| `mldsa65_rsa4096_pss_sha512` | 43 | RSA-4096, PSS with SHA-384 (salt 48) | SHA-512 |
| `mldsa65_rsa4096_pkcs15_sha512` | 44 | RSA-4096, PKCS#1 v1.5 with SHA-384 | SHA-512 |
| `mldsa65_ecdsa_p256_sha512` | 45 | ECDSA P-256 with SHA-256 | SHA-512 |
| `mldsa65_ecdsa_p384_sha512` | 46 | ECDSA P-384 with SHA-384 | SHA-512 |
| `mldsa65_ecdsa_brainpool_p256r1_sha512` | 47 | ECDSA brainpoolP256r1 with SHA-256 | SHA-512 |
| `mldsa65_ed25519_sha512` | 48 | Ed25519 | SHA-512 |
| `mldsa87_ecdsa_p384_sha512` | 49 | ECDSA P-384 with SHA-384 | SHA-512 |
| `mldsa87_ecdsa_brainpool_p384r1_sha512` | 50 | ECDSA brainpoolP384r1 with SHA-384 | SHA-512 |
| `mldsa87_ed448_shake256` | 51 | Ed448 | SHAKE256 (64 bytes) |
| `mldsa87_rsa3072_pss_sha512` | 52 | RSA-3072, PSS with SHA-256 (salt 32) | SHA-512 |
| `mldsa87_rsa4096_pss_sha512` | 53 | RSA-4096, PSS with SHA-384 (salt 48) | SHA-512 |
| `mldsa87_ecdsa_p521_sha512` | 54 | ECDSA P-521 with SHA-512 | SHA-512 |

| KEM | OID (1.3.6.1.5.5.7.6.) | Traditional part |
|---|---|---|
| `mlkem768_rsa2048_sha3_256`, `mlkem768_rsa3072_sha3_256`, `mlkem768_rsa4096_sha3_256` | 55, 56, 57 | RSA-OAEP (SHA-256, MGF1-SHA-256), 2048, 3072, 4096 bits |
| `mlkem768_x25519_sha3_256` | 58 | X25519 |
| `mlkem768_ecdh_p256_sha3_256`, `mlkem768_ecdh_p384_sha3_256`, `mlkem768_ecdh_brainpool_p256r1_sha3_256` | 59, 60, 61 | ECDH on P-256, P-384, brainpoolP256r1 |
| `mlkem1024_rsa3072_sha3_256` | 62 | RSA-OAEP, 3072 bits |
| `mlkem1024_ecdh_p384_sha3_256`, `mlkem1024_ecdh_brainpool_p384r1_sha3_256` | 63, 64 | ECDH on P-384, brainpoolP384r1 |
| `mlkem1024_x448_sha3_256` | 65 | X448 |
| `mlkem1024_ecdh_p521_sha3_256` | 66 | ECDH on P-521 |

The signature: M' = `CompositeAlgorithmSignatures2025` || Label || len(ctx) || ctx || PH(M); ML-DSA signs M' with
the label as its context (hedged, or deterministic with `.deterministic = true`), the traditional part signs M'
itself (ECDSA with the k of RFC 6979, PSS with a random salt). The context is at most 255 bytes.
`composite_sign_digest` and `composite_verify_digest` take PH(M) computed elsewhere (RFC 10073 10.5). The KEM:
the secret is SHA3-256(mlkemSS || tradSS || tradCT || tradPK || Label); RSA-OAEP carries 32 random bytes, ECDH
gives the x-coordinate and its ciphertext is the ephemeral uncompressed point; the decapsulation computes tradPK
from the private key.

The keys, signatures and ciphertexts are the concatenations of the documents: the ML-DSA seed (32 bytes) or the
ML-KEM seed d || z (64 bytes), then the traditional private key (the RSAPrivateKey of PKCS#1, an ECPrivateKey with
the curve and without the public key, the raw Ed25519, Ed448, X25519, X448 key); the ML key, then the RSAPublicKey,
the uncompressed point or the raw key; the ML-DSA signature, then the RSA signature, the DER of ECDSA or the EdDSA
signature; the ML-KEM ciphertext, then the RSA-OAEP ciphertext or the ephemeral key. Each type is a key type of
`keys.hpp` (PKCS#8 and SubjectPublicKeyInfo with the OID and no parameters, the composite bytes inside;
`read_private_key` names it `mldsa65-ecdsa-p256-sha512`, ...). The checks: the RSA key sizes, the uncompressed
points on the curve, the ML-KEM encapsulation key (FIPS 203 7.2), the all-zero X25519 / X448 secret
(`std::runtime_error`), the failed RSA-OAEP decryption (`std::runtime_error("rsa: decryption error")`). The
composite KEM is still a draft: its labels or combiner may change before the RFC. Not constant-time.

---

## Progress and cancellation of the long operations

Some operations compute for seconds inside one call (on a phone more): the public-key generations and SLH-DSA, the
password-based key derivations. They take an optional callback
(`detail/progress.hpp`, included by their headers)

```cpp
using progress_callback = std::function<bool(uint64_t done, uint64_t total)>;   // total == 0: unknown

std::atomic<bool> stop{ false };
auto priv = rsa_generate_private_key(4096, {}, 65537, [&](uint64_t done, uint64_t) {
    report(done);         // a step per prime candidate and per Miller-Rabin round
    return !stop;         // false: throws dataforge::operation_cancelled
});
```

| Operation | Where the callback goes | Units, total |
|---|---|---|
| `dsa_generate_params` | the last parameter | a prime candidate (q, p) or a Miller-Rabin round; 0 |
| `rsa_generate_private_key` | the last parameter (after `e`) | the same; 0 |
| `composite_generate_private_key` | the last parameter | the RSA part as above (the other parts are fast and do not call it) |
| `generate_private_key` (`any_key.hpp`) | `key_generation_options::progress` | that of the type's generator above (RSA, the DSA parameters, SLH-DSA, the composite types) |
| `slh_dsa_generate_private_key`, `slh_dsa_private_key`, `slh_dsa_check_private_key` | the last parameter | the hash calls of the leaves of the top tree: 2^h' · len · (w − 1) |
| the SLH-DSA and HashSLH-DSA signatures (`slh_dsa_sign`, `slh_dsa_sign_message`, ...) | `slh_dsa_options::progress` (the quark calls it in `finish()`) | the hash calls of the leaves: k · (2^a − 1) + d · 2^h' · len · (w − 1) |
| the RSA private key operations: signatures, decryption, RSA-KEM decapsulation | `rsa_signature_options::progress`; the last parameter of `rsa_decrypt` and `rsa_kem_decapsulate` | 3: the two exponentiations of the CRT and the check (coarse: numetron's exponentiation has no steps; a cancellation takes effect between them) |
| the composite types with RSA: signatures, decapsulation | `composite_signature_options::progress`; the last parameter of `composite_kem_decapsulate` | those of the RSA part (the other parts do not call it) |
| `make_signer`, `private_decrypt`, `decapsulate` (`any_pubkey.hpp`) | `signature_options::progress`, `encryption_options::progress`, `kem_options::progress` | those of the operations above (RSA, SLH-DSA, the composite types with RSA) |
| `pbkdf2` (function and quark) | the last parameter | an iteration: the blocks of the key · iterations |
| `scrypt` (function and quark) | the last parameter | a BlockMix: 2 · N · p |
| `argon2id`, `argon2i`, `argon2d` (functions and quarks) | the last parameter, after `secret` and `ad` (`{}, {}` without them) | a block of the memory: passes · blocks |
| `encrypt_private_key` (and `private_key_to_pem` with a password) | `pbes2_options::progress` | that of PBKDF2 or scrypt; PBES1 and PKCS#12: a hash iteration |
| `decrypt_private_key`, `private_key_from_pem` with a password, `sm9_private_key_from_pem` | `pbes2_limits::progress` | the same |

The callback is called on the calling thread, never concurrently, at least once per operation; with a known total
done grows, ends at total and there are at most 1025 calls. Returning false throws `operation_cancelled`
(derived from `std::exception`, not from `std::invalid_argument` or `std::runtime_error`); an exception the
callback throws itself propagates unchanged (a read of an encrypted key does not turn either into "wrong password").
Either way the byte buffers of secrets the operation holds (the seeds,
the key parts, the derived keys, the memory of scrypt and Argon2) are wiped, as on normal completion; the intermediate integers of numetron (the candidate primes) are
not wiped, on normal completion either. Without a callback the behaviour is that of before; with one the results are
the same (the Miller-Rabin rounds take the same random bases).

The other public-key operations are short: SM9 (keys, signatures, encryption), ECDSA, EdDSA, ML-KEM, ML-DSA and
the DSA and DH operations with a key take milliseconds on a desktop computer, as do the RSA operations with the keys
of up to 4096 bits. The check of a peer's DH public key
in the groups of RFC 7919 (y^q = 1, a part of `dh_check_public_key` and `dh_shared_secret`) is the Legendre symbol
(y / p) = 1, the same by Euler's criterion since p is a safe prime: 1.5 ms with ffdhe8192 instead of the 190 ms of
the exponentiation (other groups with q keep y^q mod p).

---

## Error messages

| Message | When |
|---|---|
| `authentication failed` | AEAD decryption: the tag does not match |
| `insufficient input data` | decryption input shorter than the tag, or an incomplete block where a full one is needed |
| `wrong padding` | the padding check failed (`pkcs`, `iso7816`, `ansi_x923`, `iso10126`) |
| `insufficient input data` (`cs1`, `cs2`, `cs3`) | CBC with ciphertext stealing: 1 to block-size - 1 bytes of input |
| `ciphertext stealing (padding_type::cs1, cs2, cs3) is defined for CBC only`, `CFB-8 and CFB-1 take no padding` | the padding does not suit the mode (`std::invalid_argument`) |
| `Not enough input data, at least one filled block is needed.` | ECB/CBC with `padding_type::none` and less than one block |
| `<mode>: IV reuse, ...` / `<cipher>: nonce reuse, ...` / `rc4: key reuse, ...` | a second message through one encrypter |
| `<cipher>: keystream exhausted, ...` | the block counter would wrap |
| `the operation was cancelled` (`operation_cancelled`) | a progress callback of a long public-key operation returned false |
| `<type>: signature verification failed` (`signature_verification_failed`, a `std::runtime_error`) | a signature does not match: the typed verifications (`ecdsa`, `rsa`, `dsa`, `gost3410`, `sm2`, `sm9`, `ed25519`, `ed448`, `ml-dsa`, `slh-dsa`, the composite types) and `any_verifier` (the name of the key type) |
| `<type>: this key type does not sign` (`... verify signatures`, `encrypt`, `decrypt`, `agree on keys`, `encapsulate keys`, `decapsulate keys`), `<type>: the hash ... is not one of this signature`, `<type>: an unknown signature scheme ...`, `<type>: the peer key is of another type (...)`, `<type>: the peer key has other domain parameters`, `<type>: the operation needs C++23 and numetron` | the run-time operations of `any_pubkey.hpp` (`std::invalid_argument`) |
| `<name>: wrong key size ...`, `wrong IV size`, `wrong nonce size ...`, `wrong tag size` | wrong parameters (`std::invalid_argument`) |
| `MGM: the most significant bit of the nonce must be zero` | MGM nonce |
| `GCM: empty IV` | GCM without an IV |
| `CCM: wrong nonce size, 7 to 13 bytes expected`, `CCM: wrong tag size, ...`, `CCM requires a 128-bit block cipher` | CCM parameters (`std::invalid_argument`) |
| `CCM: the message is too long for the nonce size` | CCM: the length does not fit into 15 - n bytes |
| `KW: integrity check failed`, `KWP: integrity check failed` | unwrapping: wrong KEK or damaged data |
| `KW: the key data must be a multiple of 8 bytes, at least 16`, `KW: the wrapped data must be ...`, `KWP: the key data must not be empty`, `KWP: the wrapped data must be ...` | key wrap input sizes |
| `OCB: wrong nonce size, 1 to 15 bytes expected`, `OCB: wrong tag size, 1 to 16 bytes expected`, `EAX: wrong tag size, 1 to 16 bytes expected`, `EAX: wrong tag size, 1 to 8 bytes expected for a 64-bit block cipher`, `EAX requires a 64 or 128-bit block cipher` | OCB, EAX parameters (`std::invalid_argument`) |
| `DSTU 7624 GCM: wrong IV size, 1 to N bytes expected`, `DSTU 7624 GCM: wrong tag size, 8 to N bytes expected`, `DSTU 7624 CCM: wrong nonce size, ...`, `DSTU 7624 CCM: wrong tag size, 8, 16, 32, 48 or 64 bytes (at most the block) expected`, `DSTU 7624 CCM: wrong Nb, 4, 6 or 8 expected`, `DSTU 7624 XTS: wrong IV size, N bytes expected`, `DSTU 7624 CMAC: wrong tag size, 1 to N bytes expected`, `DSTU 7624 GMAC: wrong tag size, ...`, `kalyna: wrong IV size of the DSTU 7624 CTR, the block size expected` | the DSTU 7624 modes: parameters (`std::invalid_argument`) |
| `DSTU 7624 GCM: the message and the associated data are both empty`, `DSTU 7624 GMAC: the message is empty`, `DSTU 7624 CMAC: the message is empty`, `DSTU 7624 CCM: the message is too long` | the DSTU 7624 modes: input |
| `DSTU 7624 XTS: the data must be a multiple of the block size`, `DSTU 7624 KW: the key data must be a non-empty multiple of the block size`, `DSTU 7624 KW: wrong size of the wrapped key`, `DSTU 7624 KW: integrity check failed` | DSTU 7624 XTS and KW: input sizes, unwrapping with a wrong key or damaged data |
| `SIV: the two keys must be of the same size` | SIV: K1 and K2 differ in size (`std::invalid_argument`) |
| `GCM-SIV: wrong nonce size, 12 bytes expected`, `GCM-SIV: the key must be 16 or 32 bytes` | GCM-SIV parameters (`std::invalid_argument`) |
| `scrypt: N must be a power of 2 greater than 1`, `scrypt: r and p must be positive`, `scrypt: N must be less than 2^(16 r)`, `scrypt: p * r must be less than 2^30`, `scrypt: the key size must be positive` | scrypt parameters (`std::invalid_argument`) |
| `argon2: the salt must be at least 8 bytes`, `argon2: the tag size must be at least 4 bytes`, `argon2: the number of passes must be at least 1`, `argon2: the parallelism must be 1 to 2^24 - 1`, `argon2: the memory must be at least 8 KiB per lane` | Argon2 parameters (`std::invalid_argument`) |
| `kmac: the output size must be positive`, `siphash: wrong key size, 16 bytes expected`, `siphash: the number of rounds must be at least 1` | KMAC, SipHash parameters (`std::invalid_argument`) |
| `GMAC: wrong tag size`, `GMAC: empty IV`, `GMAC: the cipher must be given without a mode`, `GMAC requires a 128-bit block cipher` | GMAC parameters (`std::invalid_argument`) |
| `GMAC: IV reuse, ...`, `xsalsa20-poly1305: nonce reuse, ...`, `ascon-aead128: nonce reuse, ...`, `aegis-128l: nonce reuse, ...`, `aegis-256: nonce reuse, ...` | a second message through one GMAC converter or encrypter |
| `ascon-aead128: wrong key size, 16 bytes expected`, `... wrong nonce size, 16 bytes expected`, `aegis-128l: wrong key size, ...`, `aegis-256: wrong nonce size, ...`, `aegis-...: wrong tag size, 16 or 32 bytes expected` | Ascon, AEGIS parameters (`std::invalid_argument`) |
| `ascon: the output size must be positive`, `ascon-cxof128: the customization string must be at most 256 bytes` | Ascon XOF parameters (`std::invalid_argument`) |
| `CMAC: the cipher must be given without a mode`, `CMAC: the tag size must not exceed the block size`, `CMAC requires a 64 or 128-bit block cipher` | CMAC parameters (`std::invalid_argument`) |
| `xts: a data unit must be at least 16 bytes` | XTS: the input (or its last sector) is 1 to 15 bytes |
| `xts: the two keys must differ`, `xts: the two keys must be of the same size`, `xts: wrong tweak size, ...`, `xts requires a 128-bit block cipher` | XTS parameters (`std::invalid_argument`) |
| `zuc: wrong key size, ...`, `zuc: wrong IV size, ...`, `zuc: wrong IV, the bytes 17..24 of a 25-byte ZUC-256 IV are 6-bit values`, `zuc: wrong bearer, 5 bits expected`, `zuc: wrong direction, 0 or 1 expected`, `zuc_mac: wrong tag size, ...` | ZUC, EEA3, EIA3 parameters (`std::invalid_argument`) |
| `zuc: key or IV reuse, ...` | a second message through one ZUC encrypter |
| `sm2: wrong private key size, 32 bytes expected`, `sm2: wrong private key, it must be in [1, n - 2]`, `sm2: wrong public key (...)`, `sm2: the ID is too long, at most 8191 bytes`, `sm2: malformed ciphertext`, `sm2: wrong ciphertext, C1 is not a point on the curve` | SM2 keys and inputs (`std::invalid_argument`) |
| `sm2: signature verification failed`, `sm2: decryption failed` | SM2: a wrong signature, a damaged ciphertext or a wrong key |
| `sm9: wrong master key size, 32 bytes expected`, `sm9: wrong master key, it must be in [1, n - 1]`, `sm9: wrong master public key (...)`, `sm9: wrong private key (...)`, `sm9: malformed ciphertext`, `sm9: wrong ciphertext, C1 is not a point of G1`, `sm9: the key size must be positive`, `sm9: unknown encryption mode`, `sm9: malformed ciphertext (SM9Cipher expected)`, `sm9: unknown C3 variant`, `sm9: unknown ciphertext format` | SM9 keys and inputs (`std::invalid_argument`) |
| `sm9: a master key kind expected`, `sm9: wrong private key size (...)`, `sm9: wrong master public key size (...)`, `sm9: not an SM9 key (...)`, `sm9: wrong master key (...)`, `sm9: wrong user key (...)`, `sm9: wrong private key structure`, `sm9: the master public key does not match the master key`, `sm9: the master public key does not fit its PEM label`, `sm9: no "SM9 SIGN MASTER PUBLIC KEY" or "SM9 ENC MASTER PUBLIC KEY" block` | the SM9 key formats of `sm9_keys.hpp` (`std::invalid_argument`) |
| `sm9: signature verification failed`, `sm9: decryption failed`, `sm9: decapsulation failed` | SM9: a wrong signature, a damaged ciphertext, a wrong key or (SM4-ECB, SM4-CBC) a wrong padding |
| `x25519: wrong private key size, 32 bytes expected`, `x25519: wrong public key size, ...`, `x448: ...`, `ed25519: wrong private key size, 32 bytes expected`, `ed25519: wrong public key size, ...`, `ed448: ...`, `ed25519: the context is longer than 255 bytes`, `ed25519: a context needs eddsa_variant::ctx or eddsa_variant::ph`, `ed25519: unknown variant` | Curve25519 / Curve448 parameters (`std::invalid_argument`) |
| `x25519: the shared secret is zero`, `x448: the shared secret is zero` | the peer's public key has a small order (`std::runtime_error`) |
| `ed25519: signature verification failed`, `ed448: signature verification failed` | a wrong signature, message, key, variant or context |
| `p256: wrong private key size, 32 bytes expected`, `p256: wrong private key, it must be in [1, n - 1]`, `p256: wrong public key (...)` (the curve's name: `p384`, `p521`, `secp256k1`, `brainpoolP256r1`, ...) | ECDSA / ECDH keys (`std::invalid_argument`) |
| `ecdsa: signature verification failed` | a wrong signature, message, key or hash |
| `gost256a: wrong private key size, 32 bytes expected`, `gost256a: wrong private key, it must be in [1, q - 1]`, `gost256a: wrong public key (...)`, `gost512a: the VKO output must be 256 or 512 bits` (the curve's name: `gost256b`, `gost512c`, ...) | GOST R 34.10-2012 keys and parameters (`std::invalid_argument`) |
| `gost3410: signature verification failed` | a wrong signature, message or key |
| `ed25519: the key is of another type (x25519)` (the names of both types), `p256: not PKCS#8`, `p256: neither PKCS#8 nor ECPrivateKey`, `p256: the parameters of ECPrivateKey are not this curve`, `ed25519: the public key does not match the private key`, `gost256a: wrong private key (...)`, `ed25519: no PRIVATE KEY block in the PEM text` | key formats: another type, a broken or inconsistent key (`std::invalid_argument`) |
| `key format: an unknown key type (<name>)` | `any_key.hpp`: a name that is not one of `key_types()` (`std::invalid_argument`) |
| `<name>: not a private key`, `<name>: no traditional form of the private key (PKCS#8 only)`, `<name>: no key` | `any_key.hpp`: a `key_info` without the key the function needs, a type without a traditional form (`std::invalid_argument`) |
| `<name>: the generation needs C++23 and numetron`, `dsa: the public key is not in the key (computing it needs C++23 and numetron)` (`dh`, `dhx`) | `any_key.hpp` compiled as C++20 or without numetron (`std::invalid_argument`) |
| `dh: an unknown group (...)`, `dsa: no named groups (...)` | `generate_private_key`: wrong `key_generation_options` (`std::invalid_argument`) |
| `key format: wrong PKCS#8 PrivateKeyInfo`, `key format: wrong SubjectPublicKeyInfo`, `key format: an unknown key type`, `key format: neither PKCS#8 nor ECPrivateKey nor RSAPrivateKey nor DSAPrivateKey` | `read_private_key`, `read_public_key` and the structure of DER (`std::invalid_argument`) |
| `rsa: wrong RSAPrivateKey`, `rsa: wrong RSAPublicKey`, `rsa: inconsistent RSAPrivateKey`, `rsa: multi-prime RSAPrivateKey (version 1) is not supported`, `rsa: the modulus is shorter than 512 bits`, `rsa: d and e are not of this n`, `rsa: p and q go together`, `rsa: neither PKCS#8 nor RSAPrivateKey` | RSA keys (`std::invalid_argument`) |
| `rsa: the key is too short for the hash`, `rsa: the key is too short for the hash and the salt`, `rsa: the message is too long for the key`, `rsa: PKCS#1 v1.5 has no DigestInfo for this hash; use PSS`, `rsa: the key must have at least 512 bits`, `rsa: e must be odd and at least 3` | RSA parameters (`std::invalid_argument`) |
| `rsa: signature verification failed`, `rsa: decryption error` | a wrong signature, message, key, hash or scheme; a damaged ciphertext, a wrong key, padding or label (`std::runtime_error`) |
| `dsa: wrong domain parameters`, `dsa: wrong private key, it must be in [1, q - 1]`, `dsa: wrong public key`, `dsa: (L, N) must be ...`, `dsa: wrong Dss-Parms`, `dsa: the key is of another type (rsa)`, `dsa: the public key does not match the private key`, `dsa: no PRIVATE KEY block in the PEM text` | DSA parameters and keys (`std::invalid_argument`) |
| `dsa: signature verification failed` | a wrong signature, message, key or hash (`std::runtime_error`) |
| `dh: wrong domain parameters`, `dh: wrong private key`, `dh: wrong public key`, `dh: wrong DHParameter`, `dh: wrong DomainParameters`, `dh: the key is of another type (dsa)`, `dh: no DH PARAMETERS block in the PEM text` | DH parameters and keys, the peer's public key (`std::invalid_argument`) |
| `key format: wrong parameters of dsa` (`dh`, `dhx`), `key format: wrong private key of dsa`, `key format: wrong public key of dsa` | `read_private_key`, `read_public_key` for DSA and DH (`std::invalid_argument`) |
| `ml-kem-768: wrong public key size, 1184 bytes expected`, `ml-kem-768: wrong public key (the modulus check failed)`, `ml-kem-768: wrong private key size, 64 (seed) or 2400 bytes expected`, `ml-kem-768: wrong private key (the hash of its encapsulation key does not match)`, `ml-kem-768: wrong ciphertext size, 1088 bytes expected` (the parameter set's name) | ML-KEM keys and inputs (`std::invalid_argument`) |
| `ml-dsa-65: wrong public key size, ...`, `ml-dsa-65: wrong private key size, 32 (seed) or ... bytes expected`, `ml-dsa-65: wrong private key`, `ml-dsa: the context is longer than 255 bytes`, `ml-dsa: the SHAKE of HashML-DSA must give 256 (SHAKE128) or 512 (SHAKE256) bits` | ML-DSA keys and parameters (`std::invalid_argument`) |
| `ml-dsa: signature verification failed` | a wrong signature, message, key, context or hash (`std::runtime_error`) |
| `slh-dsa-sha2-128s: wrong public key size, ...`, `slh-dsa-sha2-128s: wrong private key size, ...`, `slh-dsa-sha2-128s: wrong seed size, ...`, `slh-dsa: the context is longer than 255 bytes`, `slh-dsa: the SHAKE of HashSLH-DSA must give 256 (SHAKE128) or 512 (SHAKE256) bits` (the set's name: `slh-dsa-shake-256f`, ...) | SLH-DSA keys and parameters (`std::invalid_argument`) |
| `slh-dsa: signature verification failed` | a wrong signature, message, key, context or hash (`std::runtime_error`) |
| `x-wing: wrong public key size, 1216 bytes expected`, `x-wing: wrong ciphertext size, 1120 bytes expected`, `x-wing: wrong private key size, 32 bytes expected` | X-Wing (`std::invalid_argument`) |
| `mldsa65-ecdsa-p256-sha512: the context is longer than 255 bytes`, `...: wrong size of PH(M), 64 bytes expected`, `...: wrong private key (too short)`, `...: wrong public key (too short)`, `...: wrong size of the traditional private key, 32 bytes expected`, `...: wrong traditional public key (an uncompressed point expected)`, `...: the RSA key must be of 2048 bits`, `...: wrong ML-KEM public key (the modulus check failed)`, `...: wrong ciphertext (an uncompressed point expected)`, `...: wrong ciphertext (the RSA-OAEP part must be 256 bytes)`, `...: wrong ciphertext (too short)` (the type's name) | the composite signatures and KEMs (`std::invalid_argument`); the parts give their own errors (`p256: wrong ECPrivateKey (RFC 5915)`, `x25519: the shared secret is zero`, `rsa: decryption error`, ...) |
| `mldsa65-ecdsa-p256-sha512: signature verification failed` | the `composite_verify` quark (`std::runtime_error`) |
| `x25519mlkem768: wrong public key size, ...`, `... wrong ciphertext size, ...`, `... wrong private key size, ...` (the group's name: `secp256r1mlkem768`, ...), `p256: wrong public key (an uncompressed point expected)` | the hybrid key exchange; the parts give their own errors (`ml-kem-768: wrong public key (the modulus check failed)`, `x25519: the shared secret is zero`, ...) |
| `ml-kem-768: the expanded key does not match the seed`, `ml-dsa-44: wrong private key (seed)`, `(expandedKey)`, `(both)` | the private keys of ML-KEM, ML-DSA in PKCS#8 (`std::invalid_argument`) |
| `pem: no "PUBLIC KEY" block`, `pem: no END line for "..."`, `pem: wrong base64 in "..."`, `pem: headers in a PEM block (...) are not supported` | PEM (`std::invalid_argument`) |
| `encrypted key: wrong password or damaged data`, `encrypted key: an unsupported encryption (PBES2, PBES1 or the PBE of PKCS#12 expected)`, `encrypted key: an unsupported encryption scheme`, `encrypted key: wrong PBE parameters`, `encrypted key: more iterations than pbes2_limits allows`, `encrypted key: the iteration count must be at least 1`, `encrypted key: the password is not UTF-8`, `encrypted key: more PBKDF2 iterations than pbes2_limits allows`, `encrypted key: more scrypt memory than pbes2_limits allows`, `encrypted key: wrong EncryptedPrivateKeyInfo` | encrypted private keys (`std::invalid_argument`) |

---

## Test vectors

The tests in `tests/test_ciphers.cpp`, `tests/test_block_ciphers.cpp`, `tests/test_xts.cpp`,
`tests/test_block_modes.cpp`, `tests/test_aead_modes.cpp` and `tests/test_stream_ciphers.cpp` check the
implementations against the published vectors: FIPS 197 and the GCM paper (McGrew & Viega),
GOST R 34.12-2015 / 34.13-2015, RFC 7801, RFC 8891, RFC 9058, STB 34.101.31 (A.1–A.28, as in
Bee2), GB/T 32907-2016 and draft-ribose-cfrg-sm4 (SM4), RFC 8998 (SM4-GCM), RFC 3713 and
RFC 5528 (Camellia, Camellia-CTR), RFC 5794 and RFC 8269 (ARIA, ARIA-CTR, ARIA-GCM), RFC 4269 and RFC 4196 (SEED, SEED-CBC), the Twofish paper tables and the Linux kernel Twofish ECB/CBC/CTR vectors, the NESSIE Serpent vectors (via Botan) and the Linux kernel Serpent ECB/CBC/CTR vectors, RFC 2144 (CAST-128, with the 1,000,000-iteration maintenance test) and the Linux kernel CAST5 ECB/CBC/CTR vectors, the IDEA example of Lai and Massey with a sample of the Botan IDEA vectors and IDEA-CBC/OFB computed with OpenSSL, IEEE 1619 (XTS-AES), the Botan XTS vectors (AES, Twofish, Serpent) and the Linux kernel XTS vectors (AES, Serpent, Twofish, Camellia, SM4), RFC 8439, draft-irtf-cfrg-xchacha-03, the eSTREAM Salsa20 vectors, the NaCl XSalsa20
vectors and RFC 6229. `tests/test_hmac.cpp` checks HMAC against RFC 2202, RFC 4231, the Botan HMAC vectors (MD5, SHA-1, RIPEMD-160, SHA-2, SHA-3), RFC 7836 (Streebog) and STB 34.101.47 (belt-hmac, as in Bee2), and every hash against the definition of HMAC. `tests/test_ccm_kw_cmac.cpp` checks CCM against RFC 3610, NIST SP 800-38C, RFC 8998 (SM4-CCM) and RFC 5528 (Camellia-CCM), KW and KWP against RFC 3394, RFC 5649 and the NIST CAVS and Wycheproof vectors (via Botan), and CMAC against RFC 4493, NIST SP 800-38B (AES, TDEA), the Botan vectors (ARIA, Blowfish) and GOST R 34.13-2015 (Kuznyechik, Magma). `tests/test_kdf.cpp` checks PBKDF2 against RFC 6070, RFC 7914 and the Botan PBKDF2 vectors (SHA-1, SHA-2), and HKDF, HKDF-Extract and HKDF-Expand against RFC 5869 and the Botan HKDF vectors (SHA-1, SHA-256, SHA-512), KDF2 against the Botan vectors (SHA-1, SHA-256), KDF_GOSTR3411_2012_256 and KDF_TREE_GOSTR3411_2012_256 against RFC 7836, and KExp15 / KImp15 against the Magma example of R 1323565.1.017-2018 (as in gost-engine). `tests/test_hashes7.cpp` checks BLAKE3 (hash, keyed_hash, derive_key; 131-byte outputs) against the official test vectors, Kupyna-48/256/304/384/512 against the reference implementation of the authors (the DSTU 7564:2014 examples) and HMAC-Kupyna against the definition, and Skein-256/512/1024 (hash and MAC, outputs shorter and longer than the state) against the Skein 1.3 reference code (via PySkein), the paper and the Botan Skein-512 vectors. `tests/test_legacy_ciphers.cpp` checks DESX against the Crypto++ DES_XEX3 vector and DES with the whitening (pycryptodome), TEA and XTEA (1 to 64 cycles), SKIPJACK (the specification, SP 800-17, ECB and CBC), MARS, SAFER K/SK and Threefish-256/512/1024 (the Skein KAT internals) against the Crypto++ test vectors, NOEKEON and SHACAL-2 against the NESSIE vectors (via Botan and Crypto++, sampled) and Threefish-512 against Botan. `tests/test_estream.cpp` checks HC-128, HC-256, Rabbit (with and without the IV) and SOSEMANUK against the Crypto++ test vectors of the eSTREAM reference code, and SOSEMANUK against the eSTREAM xor digest of 128 KiB of keystream. `tests/test_national_ciphers.cpp` checks LEA, HIGHT, Kalyna, SIMON and SPECK against the Crypto++ test vectors (from the KISA reference code, DSTU 7624:2014 and the reference implementation of Kalyna, the SIMON and SPECK paper; ECB, CBC, CTR) and the paper vectors of Simon128/256, Speck128/256 and of the 32, 48 and 96-bit blocks (all their key sizes; also the CTR counter carried across the 24 and 48-bit words), and GOST 28147-89 against the Botan vectors and gost-engine 3.0.2: `gost89` (CFB with the key meshing; CryptoPro-A, B and the test set), `gost89-cnt` (CryptoPro-A) and `gost89-cnt-12` (the set Z) over 23 and 2100 bytes (the key changes twice), `gost-mac` (CryptoPro-A, B, the test set; 0 to 2100 bytes, 1, 4 and 8-byte tags) and `gost-mac-12`; any chunking, push and pull, both directions. `tests/test_pbe.cpp` checks CTR-ACPKM against R 1323565.1.017-2018 (Kuznyechik with N = 256 bits; ACPKM-Master, as gost-engine has them) and gost-engine 3.0.2 (9000 bytes with its sections of 4096 and 1024 bytes, Kuznyechik and Magma), the mode of the cipher quarks against the same vectors (push and pull, both directions) and against a reference of one CTR per section with random chunks (empty, shorter than a block, across section boundaries; sections down to one block), and the encrypted keys against OpenSSL 4.1 (PBES2 with HMAC-SM3 and SM4-CBC, DES-EDE3-CBC, DES-CBC; PBES1 with MD5 / SHA-1 and DES / RC2; the PBE of PKCS#12 with 3DES, 2DES, RC2-128, RC2-40, RC4-128, RC4-40) and gost-engine (PBKDF2-HMAC-Streebog-512 with Kuznyechik and Magma in CTR-ACPKM), round trips of every scheme (UTF-8 passwords with characters outside the BMP for PKCS#12), the tampered OMAC schemes and the errors. OpenSSL in turn read our files of all these schemes, gost-engine our CTR-ACPKM files, and pycryptodome our PBES1 files with MD2 (outside the suite). `tests/test_dstu7624.cpp` checks the DSTU 7624 modes of Kalyna (CTR, GCM, GMAC, CCM with Nb 4, 6, 8, XTS, KW, CMAC; 128, 256 and 512-bit blocks) against the examples of the standard as the Bouncy Castle tests have them, and against Cryptonite (CTR with 256 and 512-bit blocks, CMAC with a short last block; its GMAC of three 128-bit blocks has an error: it equals the GMAC of the blocks X0 X0 X1) and Bouncy Castle 1.87 (150 vectors: all the modes and block sizes, messages that are not whole blocks, Nb 4, 6, 8, short GCM nonces); round trips of shorter messages, the tampered tags and wrapped keys, the errors. `tests/test_gmac.cpp` checks GMAC against the Botan vectors (Bouncy Castle) and pycryptodome (truncated tags, other IV sizes), and against the GCM tag over an empty plaintext for AES, Camellia, ARIA, SM4 and Kuznyechik. `tests/test_modern_aead.cpp` checks AEGIS-128X2, 128X4, 256X2, 256X4 and AEGISMAC (all six variants, 16 and 32-byte tags) against RFC 10032 Appendix A.4 to A.8, XSalsa20-Poly1305 against the libsodium secretbox test and PyNaCl, Ascon-AEAD128, Ascon-Hash256, Ascon-XOF128 and Ascon-CXOF128 against the KAT files of the Ascon reference implementation (ascon-c, SP 800-232), and AEGIS-128L / AEGIS-256 against RFC 10032 Appendix A (16 and 32-byte tags, the vectors that must fail) and libsodium via PyNaCl. `tests/test_scrypt_argon2.cpp` checks scrypt against RFC 7914 and the Botan / OpenSSL vectors, and Argon2d, Argon2i and Argon2id against RFC 9106 and the Botan / Go x/crypto vectors (tags of 4 to 320 bytes, up to 64 lanes, with and without the secret and the associated data), and version 1.0 against the Argon2i vectors of the reference implementation (phc-winner-argon2 test.c). `tests/test_siphash_kmac.cpp` checks SipHash-2-4 (64 and 128-bit) against the vectors of the reference implementation and KMAC against NIST SP 800-185 and the Botan / OpenSSL vectors; other SipHash round counts, KMACXOF and long outputs against independent implementations (Python, pycryptodome). `tests/test_block_modes.cpp` checks CBC-CS3 against RFC 3962, CBC-CS1/CS2/CS3 (AES, Camellia) and CFB-8 / CFB-1 (AES, Camellia, ARIA, Triple DES) against OpenSSL, CFB-8 and CFB-1 against NIST SP 800-38A, the relations of CS1, CS2, CS3 and plain CBC for 64 and 128-bit block ciphers, and the paddings against their definitions. `tests/test_aead_modes.cpp` checks OCB against RFC 7253 (with the iterated test of Appendix A for AES-128/192/256 and 64, 96, 128-bit tags), EAX against the EAX paper and the Botan vectors (AES, Twofish, and the 64-bit blocks: Blowfish, DES, Triple DES; the other 64-bit ciphers by round trips), SIV against RFC 5297 and the Botan / cryptomator vectors, and AES-GCM-SIV against RFC 8452 Appendix C (via Botan). `tests/test_sm.cpp` checks SM3 against GB/T 32905-2016 and OpenSSL (via Python hashlib; also HMAC-SM3), ZUC-128, 128-EEA3 and 128-EIA3 against GM/T 0001-2012 (the bit-length EIA3 messages through the implementation), ZUC-256 and its 32, 64 and 128-bit MACs against the ZUC-256 paper (the vectors of GmSSL), and SM2 against the examples of GB/T 32918 on its test curve (draft-shen-sm2-ecdsa-02: signature, encryption, key exchange), against a Python reference on sm2p256v1 (the field, the point multiplication, signatures OpenSSL verified, encryption, key exchange) and against OpenSSL 3.5 (its DER signatures with two IDs and its DER ciphertext); the field and the curve with both 32 and 64-bit limbs; SM9 against the examples of GM/T 0044 / GB/T 38635 (the pairing values of GmSSL; the signature, key exchange, key encapsulation and encryption of Appendix A to D as in the gmsm known-answer tests, with SM4-ECB as in the standard's block cipher example; SM4-CBC, OFB and CFB against OpenSSL's SM4 with the K1 of Appendix D) and the bilinearity of the pairing with both limb types; the SM9 formats against GmSSL 3.1 (its encrypted master and user keys, master public keys, DER signature and SM9Cipher ciphertext with the HMAC-SM3 C3: read, verified and decrypted; our master public keys are the same text), both C3 variants in both forms with all modes, the forms of gmsm and the errors. GmSSL in turn read our encrypted keys and master public keys, verified our signature and decrypted our SM9Cipher (outside the suite). `tests/test_curves.cpp` checks X25519 and X448 against RFC 7748 (the vectors, 1 and 1000 iterations, the key agreement), Ed25519, Ed25519ctx, Ed25519ph, Ed448 and Ed448ph against RFC 8032 section 7 (all vectors, with both limb types), and X25519, X448, Ed25519 and Ed448 against OpenSSL 3.5 with random keys and messages; also S >= L, non-canonical points, the wrong variant or context. `tests/test_ecdsa.cpp` checks ECDSA on P-224, P-256, P-384 and P-521 against RFC 6979 A.2.4 to A.2.7 (P-224 also with the compressed keys and signatures of OpenSSL 3.5: the square root by Tonelli-Shanks) (SHA-1, SHA-224, SHA-256, SHA-384, SHA-512, the messages "sample" and "test"), on secp256k1, brainpoolP256r1 / P384r1 / P512r1 and P-521 against a Python reference of RFC 6979 (which reproduces the vectors of the RFC), and on all seven curves the public keys, ECDH and the signatures of OpenSSL 3.5; the signatures also with 32-bit limbs, the formats, compressed keys, the random k, the errors. `tests/test_gost3410.cpp` checks GOST R 34.10-2001 against gost-engine (its keys of the sets A, B, C, XchA, XchB, its signatures with GOST R 34.11-94, its VKO with our key; gost-engine in turn verified our signatures and rewrote our keys unchanged), and GOST R 34.10-2012 against the example of RFC 7091 (e, k, r, s), the certificate requests, certificates and CRLs of RFC 9215 appendix D (the 256-bit test curve, TC26-256-A, the 512-bit test curve: the keys and the signatures over the to-be-signed parts with Streebog), a Python reference on all nine curves (both limb types), VKO against RFC 7836 (256 and 512-bit outputs on paramSetA-512), KEG against gost-engine (256 and 512-bit curves, a UKM whose first half is zero too), round trips and errors. `tests/test_keys.cpp` checks the key formats against OpenSSL 3.5 (PKCS#8, SubjectPublicKeyInfo and SEC 1 keys of X25519, X448, Ed25519, Ed448, the seven EC curves and SM2: our texts are the same bytes; also compressed public keys), RFC 8410 section 10 (version 1 with an attribute and the public key; the BER and the incorrect examples are refused), the SubjectPublicKeyInfo of the certificates of RFC 9215 appendix D, the keys of gost-engine 3.0.2 on all its parameter sets (A, B, C, XA, XB, TCA to TCD, 512-bit A, B, C; the same bytes where it writes the same OIDs) and the masked, wrapped and INTEGER GOST private keys; the encrypted keys against OpenSSL 3.5 (PBKDF2 with HMAC-SHA1 / SHA256 / SHA512 and AES-128 / 192 / 256-CBC, scrypt: with its salt and IV our texts are the same bytes), PEM, round trips of all 21 key types and the errors. `tests/test_rsa.cpp` checks RSA-KEM against the example of RFC 9690 Appendix D (KDF3 with SHA-256), and RSA against OpenSSL 3.5 with keys of 1024, 1025 (the PSS encoding one byte shorter than n), 1536 (e = 3) and 2048 bits: the keys in PKCS#1, PKCS#8 and SubjectPublicKeyInfo (our texts are the same bytes), the PKCS#1 v1.5 signatures with MD5, SHA-1, SHA-224, SHA-256, SHA-384, SHA-512, SHA-512/256 and SHA3-256 (the same bytes), its PSS signatures (SHA-1, SHA-256, SHA-512 with the salt of the digest length, the largest and none) and its OAEP (SHA-1, SHA-256, SHA-256 with MGF1-SHA-1 and a label) and PKCS#1 v1.5 ciphertexts; the key generation, the components (p and q found from n, e, d) and the errors. OpenSSL in turn read our generated keys (`-check`), verified our PSS signatures and decrypted our ciphertexts (a check outside the suite). numetron's own tests check `numetron/modular.hpp` against GMP. `tests/test_ffc.cpp` checks DSA against RFC 6979 A.2.1 and A.2.2 (1024 and 2048-bit keys, SHA-1 to SHA-512, "sample" and "test": r and s), against OpenSSL 3.5 with its parameters of (1024, 160), (2048, 224), (2048, 256), (3072, 256) (the parameters, PKCS#8, `DSA PRIVATE KEY` and SubjectPublicKeyInfo: our texts are the same bytes; its signatures verify), the parameter generation and the errors; DH against OpenSSL 3.5 on ffdhe2048, ffdhe3072, PKCS#3 parameters of its own with a privateValueLength and X9.42 parameters (the shared secrets, the keys: the same bytes), the groups of RFC 7919 (checked by the generator of the test data: the primes of the RFC, q = (p - 1) / 2, both prime), the short exponents and the checks of the peer's key; the Jacobi symbol against its definition (n < 100) and the Legendre test of the peer's key against y^q mod p in the groups of RFC 7919. OpenSSL in turn checked our generated DSA parameters, keys and signatures, our DH keys and derived the same secrets with them (a check outside the suite). `tests/test_ml.cpp` checks ML-KEM and ML-DSA against a selection of the NIST ACVP vectors (usnistgov/ACVP-Server: key generation, encapsulation, decapsulation with the implicit rejection, the key checks; the signature generation of the pure and the pre-hash interfaces, of the internal one and with an external mu, deterministic and hedged; the signature verification; all 240 ML-KEM and 615 ML-DSA vectors of these files passed outside the suite), and against OpenSSL 3.5 (its keys from seeds: our PKCS#8 and SubjectPublicKeyInfo texts are the same bytes; its encapsulations; its deterministic signatures with and without a context), the forms of the private keys, the streams, the errors. OpenSSL in turn read our keys in both forms, decapsulated our ciphertexts and verified our hedged signatures (outside the suite). `tests/test_slh.cpp` checks SLH-DSA against a selection of the NIST ACVP vectors (key generation of all 12 sets; the signature generation of the pure and the pre-hash interfaces and of the internal one, deterministic and hedged; the signature verification; all 1248 vectors of these files, 120 key generations, 624 signatures, 504 verifications, passed outside the suite) and against OpenSSL 3.5 (its keys from seeds: our PKCS#8 and SubjectPublicKeyInfo texts are the same bytes; its deterministic signatures with and without a context), the streams, the errors; a debug build skips the slow keys and signatures. OpenSSL in turn verified our hedged signatures of all 12 sets with and without a context and read and rewrote our keys unchanged (outside the suite). `tests/test_hybrid.cpp` checks the hybrid key exchanges against OpenSSL 3.5.9 (its encapsulations to fixed keys of the four groups) and the parts against `ml_kem.hpp` and the classical functions; OpenSSL in turn decapsulated our encapsulations (outside the suite). `tests/test_crypto_box.cpp` checks crypto_box against libsodium (PyNaCl 1.6.2: the seed key pairs, the shared key, boxes of 0 to 131 bytes, a sealed box); libsodium in turn opened our sealed boxes (outside the suite). X-Wing: the three test vectors of its draft (keys, the encapsulation from eseed, the decapsulation) and the PEM of its X.509 example, byte for byte. `tests/test_composite.cpp` checks the composite signatures against the vectors of RFC 10073 Appendix E (all 18 types: the public key from the private one, the PKCS#8 and the SubjectPublicKeyInfo of its certificate, the same bytes; its signatures with and without a context verify, the tampered ones do not) and the M' of Appendix D, and the composite KEMs against the vectors of draft-ietf-lamps-pq-composite-kem-24 Appendix G (all 12 types: the keys and forms as above, the decapsulation of its ciphertexts) and the combiner of Appendix F; round trips, streams and errors. `tests/test_any_key.cpp` checks the keys with the type known at run time: every type of `key_types()` generated (a debug build skips the slow ones; the composite types with RSA-3072 and 4096 always), written as PKCS#8, SubjectPublicKeyInfo and the traditional form, read back as the same key, described (the public components the same as those of the public key), encrypted and read again; the names of the types against those of the readers; `describe_key` of RSA-2048 (1024 in a debug build), P-384, DSA 2048/256 of RFC 6979 (y computed), ML-DSA-65 (seed and expanded key), GOST, SLH-DSA; the DH groups and DSA of given parameters; the kinds of the containers (also the ambiguous ones) and the errors. The tests of each type check `private_key_to_der` and `public_key_to_der` of the `key_info` of OpenSSL's keys against its texts (the SubjectPublicKeyInfo OpenSSL derives from the private key: X25519 to SM2, GOST of gost-engine, RSA, DSA, DH, ML-KEM, ML-DSA, SLH-DSA), and `tests/test_pbe.cpp` `read_encrypted_key_scheme` on the files of OpenSSL and gost-engine (PBES2, PBES1, PKCS#12: the scheme, the iterations, the salt and the IV; written again with them, the same file), scrypt and the limits. `tests/test_progress.cpp` checks the progress callbacks: the same DSA parameters, RSA and composite keys, SLH-DSA keys and deterministic signatures (SHAKE and SHA2, the function and the quark), PBKDF2, scrypt and Argon2 keys (functions and quarks) and encrypted keys (PBKDF2, scrypt, PBES1, PKCS#12; written and read) with and without a callback from the same random bytes, the calls (one per candidate and round; for SLH-DSA done growing to the total of the set), the cancellation and a foreign exception of the callback. They are also the most complete usage examples.
