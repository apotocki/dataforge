# Getting Started

## Installation

DataForge is a **header-only** library. Clone the repository and add its `include` directory to
the include path of your project:

```bash
git clone https://github.com/apotocki/dataforge.git
```

There is no single umbrella header: include the iterator you use and the headers of the quarks
you need, for example:

```cpp
#include "dataforge/quark_push_iterator.hpp"   // quark_push_iterator
#include "dataforge/quark_pull_iterator.hpp"   // quark_pull_iterator
#include "dataforge/base_xx/base64.hpp"        // base64
#include "dataforge/ciphers/aes.hpp"           // aes(...)
```

The basic quarks (`int8`, `int16`, `int32`, `int64`, `le`, `be`) come with any of them.

### Dependencies

The core needs only a C++20 compiler. Some features use external libraries:

- `zlib` — deflate compression (`compression/deflate.hpp`)
- `bzip2` — bzip2 compression (`compression/bzip2.hpp`)
- `lz4` — LZ4 compression (`compression/lz4.hpp`)
- `liblzma` — LZMA compression (`compression/lzma.hpp`)
- `libzstd` — Zstandard compression (`compression/zstd.hpp`)
- `icu` — Unicode handling
- `gtest` — used only by the tests

On **Linux (Ubuntu)** you can install them with:

```bash
sudo apt install zlib1g-dev libbz2-dev liblz4-dev liblzma-dev libzstd-dev libicu-dev libgtest-dev
```

---

## First Example

Transform integers into encoded text:

```cpp
#include "dataforge/quark_push_iterator.hpp"
#include "dataforge/base_xx/base32.hpp"

#include <cstdint>
#include <iostream>
#include <iterator>
#include <string>
#include <vector>

using namespace dataforge;

int main()
{
    std::vector<uint32_t> values = { 42, 1024 };

    std::string out;
    quark_push_iterator it{ int32 | le | base32, std::back_inserter(out) };
    it << values;   // a whole range, or one value at a time: *it = 42;
    it.finish();    // flush what the quarks still hold (here: the last Base32 group)

    std::cout << out << "\n";   // FIAAAAAAAQAAA===
}
```

`int32 | le | base32` reads 32-bit integers, lays each one out as 4 little-endian bytes and
encodes the bytes as Base32. The elements of `int32` are `uint32_t` (of `int16`: `uint16_t`, and
so on); a single value of another integer type is converted, a range has to be of that type.

---

## Running Tests

The tests use GoogleTest. On Linux and macOS:

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
ctest --verbose --test-dir build
```

One test (or a group) can be run with a gtest filter:

```bash
build/dataforge_tests --gtest_filter='*base64*'
```

On Windows, run `otok install` in the repository root (it builds the external libraries into
`Otok/`), then open `dataforge.slnx` in Visual Studio.
