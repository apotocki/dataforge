# Iterators

DataForge provides two iterators that run data through a quark pipeline: the **push** iterator
(you write the input, the output goes to a destination) and the **pull** iterator (you read the
output, the input is taken from a source).

```cpp
#include "dataforge/quark_push_iterator.hpp"
#include "dataforge/quark_pull_iterator.hpp"
```

---

## Push Iterator

`quark_push_iterator` is an **output iterator**:

- It is built from a pipeline and a destination: an output iterator (e.g. `std::back_inserter`)
  or a callable. A callable gets either one output element or a span of them, so take `auto`:
  `[&](auto v) { if constexpr (requires { v.size(); }) out.append(v.begin(), v.end()); else out.push_back(v); }`.
- Each assignment pushes a value or a whole range (a span, a vector, a string) into the pipeline.
- `finish()` must be called at the end: it flushes what the quarks still hold (an incomplete
  Base32/Base64 group, the padding of a block cipher, the end of a compressed stream, an
  authentication tag).

```cpp
std::string out;
quark_push_iterator it{ int32 | le | base32, std::back_inserter(out) };
*it = 123;
*it = 456;          // or: it << 123 << 456;
it.finish();
// out == "PMAAAAGIAEAAA==="
```

A whole range at once, in one expression:

```cpp
std::vector<uint32_t> values = { 42, 1024 };   // int32 takes uint32_t elements
std::string out;
(quark_push_iterator{ int32 | le | base32, std::back_inserter(out) } << values).finish();
// out == "FIAAAAAAAQAAA==="
```

The iterator holds the state of the pipeline and cannot be copied, so `*it++ = value` (which
needs a copy) does not compile: write `*it = value` or `it << value`.

### Output that is patched afterwards

Some formats put sizes and checksums before the data they describe (an archive entry's header).
A quark that writes them emits a placeholder, streams the data, and then sends `output_patch{ offset,
bytes }` to overwrite the placeholder, followed by `output_commit{ offset }`, which means the bytes
before `offset` will not change any more (`dataforge/detail/utility/output_patch.hpp`). Such a pipeline
needs a destination that takes patches:

- `ostream_sink{ stream }` (`dataforge/basic/ostream_sink.hpp`): a seekable `std::ostream`
  (`std::ofstream` in binary mode, `std::stringstream`). Patches seek back and write in place, so
  nothing is held in memory. Offsets count from the stream position when the sink was made.
- the `linearized` quark (`dataforge/basic/linearize.hpp`): applies the patches in memory and gives
  plain bytes in order, to any output iterator or to further quarks (`... | linearized / int8 | base64`).
  It holds the bytes from the last commit to the current end.

A patching pipeline that ends in a plain output iterator does not compile (a `static_assert` names
both choices). The pull iterator does not take patches.

---

## Pull Iterator

`quark_pull_iterator` is an **input iterator**:

- It is built from a pipeline and a source: a range (a string, a vector, a span).
- Dereferencing gives a `std::span` with the next portion of the output; `++it` reads the next
  one. An empty span means the end.

```cpp
std::string data = "ewAAAMgBAAA=";   // Base64 of the little-endian bytes of 123 and 456
std::vector<uint32_t> values;

quark_pull_iterator it{ base64 | le | int32, data };
for (auto sp = *it; !sp.empty(); sp = *++it) {
    values.insert(values.end(), sp.begin(), sp.end());
}
// values == { 123, 456 }
```

The text encodings (Base16, Base32, Base58, Base64, Ascii85, Z85), the integer and endian
conversions, the ciphers and the compressors all work in both models. Base58 is one big number:
its output comes only at the end of the input.

---

## Advantages

- **Lazy evaluation** — transformations happen as data is written or read, in portions.
- **Composable** — you can easily swap or extend pipelines.
- **Streaming** — the input does not have to be in memory at once.
