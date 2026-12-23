# Design

## Philosophy

DataForge is designed with three key principles:

1. **Minimal abstractions** — each quark describes one representation of data; a conversion is defined by two neighbouring quarks.  
2. **Composition over inheritance** — pipelines are built by chaining quarks with `|`.  
3. **Performance first** — operations are inlined by the compiler, giving near-zero overhead.

---

## Core Abstractions

- **Quarks** — describe representations and operations (integers, endianness, text encodings,
  compression, encryption). See [Quarks](quarks.md).
- **Pipelines** — sequences of quarks describing transformations, built with `|` (and `/`).
- **Iterators** — run data through a pipeline: push or pull. See [Iterators](iterators.md).

---

## Example: Design in Practice

```cpp
auto pipeline = int32 | le | base32;
```

This pipeline:
1. Interprets input as 32-bit integers  
2. Lays them out as little-endian bytes  
3. Encodes the bytes in Base32  

The pipeline is a value whose type describes the whole chain of converters; an iterator runs it:

```cpp
std::string out;
quark_push_iterator it{ std::move(pipeline), std::back_inserter(out) };
it << 123 << 456;
it.finish();
// out == "PMAAAAGIAEAAA==="
```

The converters are chosen at compile time from the neighbouring quarks, so the data goes through
direct function calls with no virtual dispatch.
