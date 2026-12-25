[![Windows MSVC Tests](https://github.com/apotocki/dataforge/actions/workflows/msvc-tests.yml/badge.svg)](https://github.com/apotocki/dataforge/actions/workflows/msvc-tests.yml)
[![Linux GCC Tests](https://github.com/apotocki/dataforge/actions/workflows/linux-tests.yml/badge.svg)](https://github.com/apotocki/dataforge/actions/workflows/linux-tests.yml)
[![macOS Tests](https://github.com/apotocki/dataforge/actions/workflows/macos-tests.yml/badge.svg)](https://github.com/apotocki/dataforge/actions/workflows/macos-tests.yml)
[![Docs](https://github.com/apotocki/dataforge/actions/workflows/docs.yml/badge.svg)](https://dataforge.otok-dev.com/)
# DataForge

**DataForge** is a modern C++20 header-only library for building declarative, composable data transformation pipelines.  
It provides both push (output) and pull (input) iterator-based interfaces for applying arbitrary chains of conversions, including encoding, decoding, compression, encryption, hashing, and Unicode operations.  
Transformations are described using *quarks* — small, composable objects that can be chained together with the `|` operator.

**Documentation:** https://dataforge.otok-dev.com/ (the sources are in [docs/](docs/)).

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

> 📁 **See the [examples/](examples/) folder for complete working examples**: Base64, CRC, MD5 and AES.
> 
> 🧪 **For comprehensive algorithm coverage and advanced pipeline patterns, explore the [tests/](tests/) directory** — it contains hundreds of real-world examples demonstrating every supported algorithm, from basic CRC checksums to complex multi-stage encryption pipelines.

## One pipeline for all of it

Integers and byte order, text encodings, checksums, hashes, ciphers, compression and Unicode conversions are quarks
of one library, so a single declarative pipeline can go from integers through their bytes, compression and encryption
to Base64 text.

## Key Features

The [Algorithms](https://dataforge.otok-dev.com/algorithms/) pages describe each algorithm, with examples that are dataforge's tests.

- **Integers ↔ bytes**: integers of 8 to 64 bits, little- or big-endian.
- **Text encodings**: Base16, Base32, Base58, Base64, Ascii85, Z85, and any base `1 < N < 256` with a custom
  alphabet.
- **Checksums**: Adler-32, BSD, CRC-8 / 16 / 32 / 64.
- **Hashes**: the MD, SHA, BLAKE and RIPEMD families and the national standards (GOST, Streebog, SM3, Kupyna, belt),
  among others.
- **MACs and key derivation**: HMAC, CMAC, KMAC, Poly1305, SipHash; PBKDF2, HKDF, scrypt, Argon2, bcrypt and others.
- **Ciphers**: AES and many other block ciphers with their modes, stream ciphers, authenticated encryption.
- **Public key**: RSA, DSA, DH, elliptic curves (with SM2, SM9 and GOST), post-quantum ML-KEM, ML-DSA and SLH-DSA,
  hybrids; PEM and DER key files. RSA, DSA and DH need C++23 and
  [numetron](https://github.com/apotocki/numetron).
- **Compression**: Deflate, Bzip2, LZ4, LZMA / LZMA2, Zstandard (with their external libraries); reading
  [ARJ and RAR archives](https://dataforge.otok-dev.com/features/archives/), writing ARJ.
- **Unicode**: UTF-7 / 8 / 16 / 32, the encodings of [ICU](https://icu.unicode.org/) (needs ICU), grapheme breaking
  ([UAX #29](https://unicode.org/reports/tr29/)).
- **Bitwise operations**: XOR, AND, OR, ADD, SUB with a repeating key, NOT, shifts and rotations.

The API and the rules of the cryptography (key and IV lifetime, tags, one message per encrypter) are in
[Encryption](https://dataforge.otok-dev.com/features/encryption/).

> ⚠️ **Functionality, not hardening.** The cryptography is written for correctness. It is not hardened against timing
> and other side-channel attacks; for production encryption use a specialized, hardened library.

## Using DataForge

DataForge is header-only: clone the repository and add its `include/` directory to the include path of your project.

### With otok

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

SHA-1, SHA-2 and CRC-32 use the SHA, AVX-512, SSE4.1, PCLMULQDQ and ARMv8 instructions of the CPU, detected at run
time, with a portable fallback. `DATAFORGE_ACCEL_PROFILE` forces a tier at compile time:
see [Hardware Acceleration](https://dataforge.otok-dev.com/advanced/acceleration/).

## License

Distributed under the [Boost Software License, Version 1.0](LICENSE_1_0.txt).

---

## As an advertisement...
The Dataforge library is used in Otok Hex, my hex editor for iPhone, iPad and Android. Please check out my applications:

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

Otok Hex (formerly PotoHEX) is a hex editor for iPhone, iPad and Android: view and edit any file byte by byte next to its text in the encoding you choose, and run checksums, hashes, encoders, ciphers and compressors on any part of it. On every platform it also gives Wi-Fi access to the files from your PC.

If you find this project useful, you can support my open-source work by trying Otok Hex.

---

Feedback is welcome!

