[![Windows MSVC Tests](https://github.com/apotocki/dataforge/actions/workflows/msvc-tests.yml/badge.svg)](https://github.com/apotocki/dataforge/actions/workflows/msvc-tests.yml)
[![Linux GCC Tests](https://github.com/apotocki/dataforge/actions/workflows/linux-tests.yml/badge.svg)](https://github.com/apotocki/dataforge/actions/workflows/linux-tests.yml)
[![macOS Tests](https://github.com/apotocki/dataforge/actions/workflows/macos-tests.yml/badge.svg)](https://github.com/apotocki/dataforge/actions/workflows/macos-tests.yml)
[![Docs](https://github.com/apotocki/dataforge/actions/workflows/docs.yml/badge.svg)](https://apotocki.github.io/dataforge/)
# DataForge

**DataForge** is a modern C++20 header-only library for building declarative, composable data transformation pipelines.  
It provides both push (output) and pull (input) iterator-based interfaces for applying arbitrary chains of conversions, including encoding, decoding, compression, encryption, hashing, and Unicode operations.  
Transformations are described using *quarks* — small, composable objects that can be chained together with the `|` operator.

**Documentation:** https://apotocki.github.io/dataforge/ (the sources are in [docs/](docs/)).

## Quick Example

```cpp
#include "dataforge/quark_push_iterator.hpp"
#include "dataforge/quark_pull_iterator.hpp"
#include "dataforge/base_xx/base64.hpp"

using namespace dataforge;

std::string input = "Hello, World!";
std::string base64_result;

// Create a pipeline: input bytes → Base64 encoding → output
auto push_it = quark_push_iterator(int8 | base64, std::back_inserter(base64_result));
*push_it = input;
push_it.finish();

std::cout << "Encoded: " << base64_result << std::endl;  // Output: SGVsbG8sIFdvcmxkIQ==

// Reverse the process: Base64 → decoded bytes
std::string decoded_result;
auto pull_it = quark_pull_iterator(base64 | int8, base64_result);
for (auto span = *pull_it; !span.empty(); span = *++pull_it) {
    std::copy(span.begin(), span.end(), std::back_inserter(decoded_result));
}

std::cout << "Decoded: " << decoded_result << std::endl;  // Output: Hello, World!
```

**More complex pipelines** can chain multiple transformations:
```cpp
// bytes → deflate → AES-CBC → Base64, and back
auto seal = int8 | deflated() / int8 | aes(128, key, cbc(iv, padding_type::pkcs)) / int8 | base64;
auto open = base64 | int8 / aes(128, key, cbc(iv, padding_type::pkcs)) | int8 | inflated();
```
(`q / int8` keeps the output of `q` as bytes; see [Advanced Pipelines](docs/advanced/pipelines.md).)

> 📁 **See the [examples/](examples/) folder for complete working examples** including MD5 hashing, AES encryption, and more advanced use cases.
> 
> 🧪 **For comprehensive algorithm coverage and advanced pipeline patterns, explore the [tests/](tests/) directory** — it contains hundreds of real-world examples demonstrating every supported algorithm, from basic CRC checksums to complex multi-stage encryption pipelines.

## Why DataForge is Unique

DataForge combines multiple types of data transformations in one consistent framework, unlike other libraries that cover only subsets of functionality.

| Feature / Capability         | DataForge | Crypto++ | Boost | ICU | range-v3 |
|-------------------------------|:---------:|:--------:|:----:|:---:|:--------:|
| Integer ↔ Bytes + Endian     | ✅        | ❌       | ❌   | ❌  | ❌       |
| base16/32/58/64/ascii85/z85  | ✅        | ✅       | ❌   | ❌  | ❌       |
| Custom Base 1 < N < 256      | ✅        | ❌       | ❌   | ❌  | ❌       |
| Checksums (crc, adler, bsd) | ✅        | ❌       | ❌   | ❌  | ❌       |
| Hashes (MD, SHA, Blake, etc)| ✅        | ✅       | ❌   | ❌  | ❌       |
| Encryption/Decryption        | ✅        | ✅       | ❌   | ❌  | ❌       |
| Compression / Decompression  | ✅        | ❌       | ❌   | ❌  | ❌       |
| Unicode Conversions (UTF)    | ✅        | ❌       | ❌   | ✅  | ❌       |
| ICU Charset Conversions      | ✅        | ❌       | ❌   | ✅  | ❌       |
| Grapheme Breaking            | ✅        | ❌       | ❌   | ✅  | ❌       |
| Header-only                  | ✅        | ❌       | ✅   | ❌  | ✅       |
| Push/Pull iterator pipelines | ✅        | ❌       | ✅ (filters) | ❌ | ✅       |

**Key point:** DataForge allows chaining transformations like integer → endian → compression → encryption → base encoding in one declarative pipeline.

## Key Features

### 1. Integer ↔ Byte sequence conversions (with endianness)
- Convert sequences of integers of various sizes to/from byte sequences.
- Configurable **little-endian** or **big-endian** representation.

### 2. Encoding / Decoding
- **Base16, Base32, Base58, Base64, ASCII85, Z85**.
- Arbitrary base conversion with `1 < N < 256` and a custom alphabet — effectively a positional numeral system transformation.

### 3. Checksums
- BSD checksum
- Adler32
- CRC8, CRC16, CRC32, CRC64

### 4. Hash Functions
- MD2, MD4, MD5, MD6
- RIPEMD, Tiger
- SHA1, SHA2, SHA3 (also SHAKE128 / SHAKE256)
- Belt, GOST, Streebog, Whirlpool, Blake, BLAKE2sp (also keyed), BLAKE3 (also keyed and key derivation)
- Kupyna (DSTU 7564), Skein-256 / 512 / 1024 (also Skein-MAC)
- Ascon-Hash256, Ascon-XOF128, Ascon-CXOF128 (NIST SP 800-232)
- SM3 (GB/T 32905-2016)

### 5. Encryption / Decryption
- Block ciphers: AES (Rijndael), Belt (STB 34.101.31), Kuznyechik and Magma (GOST R 34.12-2015; also GOST 28147-89),
  Camellia, ARIA, SEED, SM4, LEA, HIGHT, Kalyna (DSTU 7624), SIMON, SPECK, Twofish, Serpent, RC5, RC6, CAST5,
  IDEA, Blowfish, DES / Triple DES, RC2; for compatibility: DESX, TEA, XTEA, SKIPJACK, SAFER K/SK, NOEKEON, MARS,
  SHACAL-2, Threefish-256 / 512 / 1024
- Modes: ECB, CBC (also with ciphertext stealing CS1/CS2/CS3), PCBC, CFB (also CFB-8, CFB-1), OFB, CTR; XTS (disk sectors); CTR-ACPKM (GOST key meshing, Kuznyechik and Magma); the GOST 28147-89 gamma modes (CNT, CFB) with the CryptoPro key meshing; authenticated GCM, CCM, OCB, EAX, SIV, AES-GCM-SIV and MGM; key wrap KW and KWP (RFC 3394, RFC 5649); the Belt modes (DWP, CHE,
  WBL, KWP, SDE, BDE, FMT); the DSTU 7624 modes of Kalyna (CTR, GCM, GMAC, CCM, XTS, KW, CMAC)
- Stream ciphers: ChaCha20, XChaCha20, Salsa20 (also /12 and /8), XSalsa20, ZUC-128 / ZUC-256 (also 3GPP 128-EEA3), RC4
- Authenticated encryption: ChaCha20-Poly1305, XChaCha20-Poly1305, XSalsa20-Poly1305 (the NaCl / libsodium secretbox),
  Ascon-AEAD128 (NIST SP 800-232), AEGIS-128L and AEGIS-256 (also AEGIS-128X / 256X, AEGISMAC), AES-GCM and the other modes above
- MACs: HMAC (over any of the hashes), CMAC and GMAC (over the block ciphers), the GOST 28147-89 MAC, KMAC, SipHash, Poly1305, belt-mac,
  128-EIA3 and the ZUC-256 MAC
- Encrypted private keys: PBES2 (PBKDF2 / scrypt with AES, SM4, Triple DES, DES; the GOST schemes of RFC 9337 with
  CTR-ACPKM), PBES1 and the PBE of PKCS#12 for old files
- Key derivation and password hashing: PBKDF2, HKDF, scrypt, Argon2 (d, i, id), bcrypt ($2a$ / $2b$ / $2y$),
  EVP_BytesToKey (`openssl enc`), belt-krp, HChaCha20, HSalsa20
- Tokens: Fernet (AES-128-CBC with HMAC-SHA256)
- Public key: X25519, X448 (RFC 7748); `crypto_box` and the sealed boxes of NaCl / libsodium; Ed25519, Ed25519ctx,
  Ed25519ph, Ed448, Ed448ph (RFC 8032); ECDSA (RFC 6979
  deterministic or random k) and ECDH on P-224, P-256, P-384, P-521, secp256k1, brainpoolP256r1 / P384r1 / P512r1; GOST R
  34.10-2012 signature and VKO on the TC26 / CryptoPro curves; SM2
  (GB/T 32918) signature, encryption and key exchange over sm2p256v1; RSA (RFC 8017: PKCS#1 v1.5 and PSS
  signatures, OAEP and PKCS#1 v1.5 encryption, key generation), DSA (FIPS 186-4, RFC 6979) and finite field DH
  (the groups of RFC 7919, PKCS#3, X9.42): C++23 with [numetron](https://github.com/apotocki/numetron)
- Post-quantum: ML-KEM-512 / 768 / 1024 (FIPS 203), ML-DSA-44 / 65 / 87 (FIPS 204) and the 12 sets of SLH-DSA
  (FIPS 205, SHA2 and SHAKE); the signatures pure and pre-hashed (HashML-DSA, HashSLH-DSA), with contexts,
  deterministic or hedged; the hybrid key exchanges of TLS 1.3 (RFC 10024: X25519MLKEM768,
  SecP256r1MLKEM768, SecP384r1MLKEM1024; and X448MLKEM1024 of OpenSSL); X-Wing (X25519 + ML-KEM-768); the
  composite signatures of RFC 10073 (ML-DSA with RSA, ECDSA, Ed25519, Ed448: 18 types) and the composite KEMs of
  draft-ietf-lamps-pq-composite-kem (ML-KEM with RSA-OAEP, ECDH, X25519, X448: 12 types)
- Key formats: PKCS#8, SubjectPublicKeyInfo, SEC 1 ECPrivateKey, PKCS#1, the DSA and DH forms in DER and PEM for all of these keys (as
  OpenSSL and gost-engine write them); encrypted PKCS#8 (PBES2: PBKDF2 or scrypt, AES-CBC); any key type at run time
  (writing, generation, the components, the kind of a container: `pubkey/any_key.hpp`) and its operations: streaming
  signatures, encryption, key agreement, key encapsulation (`pubkey/any_pubkey.hpp`)
- Identity-based: SM9 (GM/T 0044, GB/T 38635) signature, encryption (KDF stream or SM4), key encapsulation and key exchange; the GM/T 0080 formats (SM9Cipher, the keys in PKCS#8 and PEM, as GmSSL)

See [docs/features/encryption.md](docs/features/encryption.md) for the API and the rules
(key and IV lifetime, tags, one message per encrypter).

### 6. Compression / Decompression
- Deflate
- Bzip2
- LZ4
- LZMA, LZMA2
- Zstandard (levels, checksum, long distance matching, dictionaries)  
*(requires corresponding external libraries)*
- ARJ archives: reading (methods 0-4, self-extracting archives) as a stream of entry events,
  writing (methods 0-4; headers patched in a seekable output or through `linearized`), and the raw
  ARJ codec (`arj_codec`, both directions); no external library
- RAR archives: reading as a stream of entry and service events; no external library. RAR 5.0 format: methods
  0-5 with the delta, x86 and ARM filters, the RAR 7 algorithm for dictionaries over 4 GiB, solid, multi-volume and
  self-extracting archives, encrypted entries and headers (AES-256 with a password), CRC32 and BLAKE2sp checked.
  RAR 1.5-4.x format: the RAR 2.9 compression (LZ with the standard filters, PPMd), solid and multi-volume archives,
  encrypted entries and headers (AES-128). Not read: the compression of RAR 1.5 and 2.0

### 7. Unicode Encoding Conversions
- UTF-7, UTF-8, UTF-16, UTF-32

### 8. ICU-based String Encoding Conversions
- Any encoding supported by the [ICU library](https://icu.unicode.org/)  
*(requires ICU library)*

### 9. Grapheme Breaker
- Splits a Unicode string into graphemes according to the [Unicode Standard](https://unicode.org/reports/tr29/).

### 10. Bitwise Operations
- XOR, AND, OR, ADD, SUB (mod 256) with a repeating key, NOT; the XOR schemes of CyberChef (input / output
  differential, cascade, null preserving)
- Shifts and rotations of each byte or of the whole data as one bit string (`basic/bitwise.hpp`)


## Using DataForge with otok

DataForge is published in the [otok](https://github.com/otok-dev/otok) index as `apotocki/dataforge` (Windows, Linux,
Apple platforms, Android): its headers, product `DataForge`.

```toml
[deps.dataforge]
recipe = "apotocki/dataforge"
version = "~> 0.1"
```

The recipe has no dependencies. A few headers need other libraries. Add the ones you use to your own `otok.toml`
(or take them from your system), and name their products beside `DataForge`:

| Headers | Library (otok recipe) | Product |
|---|---|---|
| `compression/deflate.hpp` | `apotocki/zlib` (Windows, Linux; on Apple platforms and Android the system's `libz`) | `ZLIB` |
| `compression/bzip2.hpp` | `apotocki/bzip2` | `BZip2` |
| `compression/lz4.hpp` | `apotocki/lz4` | `LZ4` |
| `compression/lzma.hpp` | `apotocki/lzma` | `LZMA` |
| `compression/zstd.hpp` | `apotocki/zstd` | `Zstd` |
| `unicode/icu.hpp` | `apotocki/icu4c` | `ICU` |
| `pubkey/rsa.hpp`, `dsa.hpp`, `dh.hpp`; the RSA, DSA and DH types of `any_key.hpp`, `any_pubkey.hpp`, `composite.hpp` (C++23) | `apotocki/numetron` (≥ 0.1.1) | `Numetron` |

## Installation for Running Tests

The library itself is **header-only** — nothing needs to be built for use in your projects.  
However, the test suite depends on external libraries (**zlib, icu, bzip2, lz4, liblzma, zstd, gtest**).

### Windows (Visual Studio)

The libraries are built from source by [otok](https://github.com/otok-dev/otok) as `otok.toml` and `otok.lock` describe, into a local `Otok/` folder:

1. Install otok (`scoop bucket add otok https://github.com/otok-dev/scoop-bucket`, `scoop install otok`, or the zip of a release).
2. Run `otok install` in the repository root (the first run builds the libraries, later ones take them from otok's cache).
3. Open `dataforge.slnx`, build the `x64` platform (Debug or Release) and run `dataforge_tests`.

The libraries are static: no DLLs need to be on the `PATH`.

### Linux and macOS

The CMake build (`build.sh`) uses the system's packages: `zlib1g-dev libicu-dev libbz2-dev liblz4-dev liblzma-dev libzstd-dev libgtest-dev` on Ubuntu, `icu4c lz4 xz zstd googletest` from Homebrew on macOS.

The tests of RSA, DSA and DH need C++23 and numetron and are skipped by default; `-DDATAFORGE_NUMETRON_DIR=<a checkout of numetron>` builds the tests with them.

## Hardware Acceleration

The **SHA-1** and **SHA-2** families and **CRC-32** support compile-time selectable
hardware-accelerated processing. All variants always have a portable scalar
fallback, so acceleration never changes results — only throughput.

### Acceleration profile

A single macro `DATAFORGE_ACCEL_PROFILE` selects the ISA tier for **all**
accelerated algorithms. Set it via `-DDATAFORGE_ACCEL_PROFILE=<value>`:

| Value | Name | Description |
|------:|------|-------------|
| `-1` | `AUTO` *(default)* | Runtime CPU detection — picks the best backend at first use via CPUID / `getauxval`, cached for the lifetime of the process. |
| `0` | `SCALAR` | Pure C++ — no ISA intrinsics. Compiles and runs anywhere. |
| `1` | `X86_SHA_NI` | x86 forced: SHA-NI + SSE4.1 for SHA-1/224/256; SSE4.1 for SHA-512 family. No runtime probing — CPU **must** support these. |
| `2` | `X86_AVX512` | x86 forced: SHA-NI for SHA-1/224/256 + AVX-512 message schedule for **all** SHA-2 variants including SHA-224/256. CPU **must** support AVX-512F/VL. |
| `3` | `ARM_NEON` | AArch64 forced: NEON-vectorised SHA-512 message schedule; SHA-1/224/256 use scalar. Runs on **any** AArch64 CPU. |
| `4` | `ARM_SHA` | AArch64 forced: SHA2 crypto extension for SHA-1/224/256; NEON for SHA-384/512. Requires `HWCAP_SHA2` (e.g. Cortex-A53+crypto, A55, A57…). |
| `5` | `ARM_CRYPTO` | AArch64 forced: SHA2 crypto extension for SHA-1/224/256 **and** SHA-512 hardware extension for SHA-384/512. Requires both `HWCAP_SHA2` and `HWCAP_SHA512` (ARMv8.2-A+sha3, e.g. Cortex-A55 rev≥1, Apple M-series, Neoverse). |

> **Note:** "Forced" profiles (`1`–`4`) call intrinsics directly without any
> runtime CPU check. Running a forced binary on a CPU that lacks the required ISA
> will cause an illegal-instruction signal. A profile targeting the wrong
> architecture (e.g. `X86_SHA_NI` on ARM) is silently downgraded to `SCALAR`.

### Backends

#### SHA-1

- **x86 SHA-NI** — Intel SHA Extensions (`_mm_sha1rnds4` / `_mm_sha1nexte` /
  `_mm_sha1msg1` / `_mm_sha1msg2`). Fastest single-block path for SHA-1.
  Used by `X86_SHA_NI`, `X86_AVX512`, and `AUTO` (when CPUID detects SHA).
- **ARM SHA1** — AArch64 crypto extensions (`vsha1cq` / `vsha1pq` / `vsha1mq` /
  `vsha1su0q` / `vsha1su1q`). Used by `ARM_CRYPTO` and `AUTO` (when
  `HWCAP_SHA1` is set in `getauxval(AT_HWCAP)`).

#### SHA-2 (224 / 256)

- **x86 SHA-NI** — Intel SHA Extensions (`_mm_sha256rnds2` / `msg1` / `msg2`).
  Fastest single-block path. Used by `X86_SHA_NI`, `X86_AVX512`, and `AUTO`.
- **x86 AVX-512** — vectorised message schedule (AVX-512F + AVX-512VL, `vprord`)
  for SHA-224/256. Used by `X86_AVX512` only (SHA-NI is faster per block, so it
  is never selected in `AUTO` mode for this family).
- **ARM SHA2** — AArch64 crypto extensions (`vsha256hq` / `vsha256su*`).
  Used by `ARM_CRYPTO` and `AUTO` (when `HWCAP_SHA2` is present).

#### SHA-2 (384 / 512 / 512-224 / 512-256)

- **x86 AVX-512** — vectorised message schedule using `vprorq` (64-bit lane
  rotate), 8-way unrolled compression. Used by `X86_AVX512` and `AUTO` (when
  AVX-512F/VL is available and the OS has enabled the register state via `XCR0`).
- **x86 SSE4.1** — same two-wide XMM schedule but 64-bit rotations decomposed
  into shift-or pairs. Used by `X86_SHA_NI` and `AUTO` (when AVX-512 is absent).
  Present on virtually all x86-64 hardware since ~2008.
- **ARM SHA-512** — ARMv8.2-A extension (`vsha512hq` / `vsha512h2q` /
  `vsha512su0q` / `vsha512su1q`). Used by `ARM_CRYPTO` and `AUTO` (when
  `HWCAP2_SHA512` is set in `getauxval(AT_HWCAP2)`).
- **ARM NEON** — vectorised message schedule using baseline NEON 64-bit lane
  operations (shift-or pairs). Available on **all AArch64** CPUs (Cortex-A53
  and later). Used by `ARM_NEON`, `ARM_CRYPTO` (as fallback when SHA-512
  extension is absent), and `AUTO` (when SHA-512 extension is absent).

#### CRC-32

All named variants (`crc32_type`) and `crc32_update`; a `crc_custom_qrk<32>` is computed byte by byte.

- **x86 PCLMULQDQ** — folding by carry-less multiplication, 64 bytes a step.
  Used by `X86_SHA_NI`, `X86_AVX512`, and `AUTO` (when CPUID detects PCLMULQDQ).
- **ARM PMULL** — the same folding. Used by `ARM_SHA`, `ARM_CRYPTO`, and `AUTO`
  (when `HWCAP_PMULL` is set).
- **ARM CRC32** — the CRC32 instructions, for the polynomials of ZIP and CRC-32C: data
  shorter than 64 bytes, the rest after the folding, and CPUs without PMULL. Used by
  `ARM_CRYPTO` and `AUTO` (when `HWCAP_CRC32` is set).
- **Portable** — slicing-by-8. MSVC's ARM64 compiler and `ARM_NEON` always take it.

On GCC/Clang the intrinsics for each backend are enabled per-function via
`__attribute__((target(...)))`, so no global `-msha` / `-mavx512*` /
`-march=armv8-a+sha2` / `-march=armv8.2-a+sha3` flags are needed to *build*
them; on MSVC they are always available.

### How `AUTO` chooses a backend

| Algorithm | x86 | AArch64 |
|-----------|-----|---------|
| SHA-1 | SHA-NI → scalar | SHA1 crypto ext → scalar |
| SHA-224/256 | SHA-NI → scalar | SHA2 crypto ext → scalar |
| SHA-384/512/… | AVX-512 → SSE4.1 → scalar | SHA-512 ext → NEON → scalar |
| CRC-32 | PCLMULQDQ → slicing-by-8 | PMULL → CRC32 instructions → slicing-by-8 |

### CMake / compiler examples

```bash
# Default (auto-detect)
cmake -S . -B build

# Force scalar everywhere
cmake -S . -B build -DDATAFORGE_ACCEL_PROFILE=0

# Force x86 SHA-NI + SSE4.1  (profile 1)
cmake -S . -B build -DDATAFORGE_ACCEL_PROFILE=1

# Force x86 AVX-512 for all SHA-2 including SHA-224/256  (profile 2)
cmake -S . -B build -DDATAFORGE_ACCEL_PROFILE=2

# Force AArch64 NEON for SHA-512, scalar for SHA-1/256  (profile 3)
cmake -S . -B build -DDATAFORGE_ACCEL_PROFILE=3

# Force AArch64 crypto extensions (SHA2 + SHA-512)  (profile 4)
cmake -S . -B build -DDATAFORGE_ACCEL_PROFILE=4
```

Without CMake (direct compiler define):

```bash
g++ ... -DDATAFORGE_ACCEL_PROFILE=2
```

## License

Distributed under the [Boost Software License, Version 1.0](LICENSE).

---

## As an advertisement...
The Dataforge library is used in Otok Hex, my hex editor for iPhone and iPad. Please check out my applications:

<table align="center" border="0" cellspacing="0" cellpadding="0">
  <tr>
    <td>
      <a href="https://apps.apple.com/us/app/otok-hex-hex-editor/id1620963302">
        <img src="https://is1-ssl.mzstatic.com/image/thumb/Purple221/v4/6a/93/54/6a9354b8-3046-8e7c-7459-ba0a27920013/AppIcon-0-0-1x_U007epad-0-1-0-85-220.png/140x140bb.png" width="70" />
      </a>
    </td>
    <td>
      <b>Otok Hex</b> &mdash; Hex Editor<br />
      <a href="https://apps.apple.com/us/app/otok-hex-hex-editor/id1620963302">App Store</a> (iPhone, iPad) &middot; <a href="https://play.google.com/store/apps/details?id=com.potohex">Google Play</a> (Android)
    </td>
  </tr>
</table>

Otok Hex (formerly PotoHEX) is a hex editor for iPhone and iPad: view and edit any file byte by byte next to its text in the encoding you choose, and run checksums, hashes, encoders, ciphers and compressors on any part of it. On Android it lets you inspect any file's bytes in hex and text, with Wi-Fi access to the files from your PC.

If you find this project useful, you can support my open-source work by trying Otok Hex on the [App Store](https://apps.apple.com/us/app/otok-hex-hex-editor/id1620963302) or [Google Play](https://play.google.com/store/apps/details?id=com.potohex).

---

Feedback is welcome!

