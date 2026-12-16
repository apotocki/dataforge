# DataForge

**DataForge** is a header-only C++20 library for building composable, zero-overhead data transformation pipelines.  
It provides a unique abstraction called **quarks** that can be composed into iterators, enabling seamless encoding, decoding, encryption, and transformation of data streams.

---

## Why DataForge?

- **Composable**: Pipelines are built using simple building blocks (quarks).
- **Header-only**: No external build steps; just `#include` and use.
- **Zero-overhead abstractions**: Uses C++ iterators and modern templates for compile-time composition.
- **Wide scope**: Supports integer conversions, endian transformations, text encoding, compression, and cryptography.
- **Cross-platform**: Works on Windows, Linux, macOS.

> DataForge combines the expressiveness of functional pipelines with the efficiency of low-level C++.

---

## Quick Example

```cpp
#include "dataforge/quark_push_iterator.hpp"
#include "dataforge/base_xx/base32.hpp"

#include <iterator>
#include <string>

using namespace dataforge;

// 32-bit integers -> little-endian bytes -> Base32 text
std::string out;
quark_push_iterator it{ int32 | le | base32, std::back_inserter(out) };
*it = 123;
*it = 456;
it.finish();   // flushes the last Base32 group and the padding
// out == "PMAAAAGIAEAAA==="
```

Next: [Getting Started](getting-started.md), then [Quarks](quarks.md) and [Iterators](iterators.md).
