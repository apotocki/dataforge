# BLAKE and BLAKE2

The hashes of `dataforge/hashes/blake.hpp`: BLAKE, the SHA-3 finalist (`blake224`, `blake256`, `blake384`,
`blake512`), and its successor BLAKE2 of RFC 7693 (`blake2s224`, `blake2s256`, `blake2b384`, `blake2b512`). BLAKE2 is
the one in use - `b2sum`, Argon2, WireGuard, libsodium -; the two give different hashes of the same data. A BLAKE2
size is its output length parameter, not a cut of a longer hash. The faster [BLAKE3](blake3.md) has a header of its own.

BLAKE2sp (`blake2sp()`, keyed: `blake2sp_keyed(key)`, a key of 1 to 32 bytes) is in `dataforge/hashes/blake2sp.hpp`:
eight BLAKE2s leaves under a BLAKE2s root, a 32-byte hash of its own, the one RAR 5 archives use.

A hash quark takes bytes (`int8`) and gives its bytes when the iterator is finished; `| base16l` turns them into hex
digits in lower case, the line `b2sum` prints (`base16u`: upper case), and without it the bytes themselves come out
(into a `std::vector<uint8_t>`, an array). A BLAKE2 type constructed with a key, `blake2b512_t(key, nullptr)`, is
BLAKE2's keyed mode, a MAC (at most 32 bytes of key for BLAKE2s, 64 for BLAKE2b).

```cpp
--8<-- "tests/algorithm_examples/blake.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/blake.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [BLAKE/BLAKE2 reference](https://apps.otok-dev.com/hex/algorithms/en/blake.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>

## The hash of a text {#abc}

```cpp
--8<-- "tests/algorithm_examples/blake.cpp:abc"
```

[Try it in Compiler Explorer](ce:blake/abc){ .md-button .try-it }

BLAKE2s-256, the example of RFC 7693: the hash of WireGuard, made for 32-bit processors.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/blake.html#example-abc): the hash opens
there in a new tab, its 32 bytes `50 8C 5E 8C …`.

## The hash of a part of a file {#part}

```cpp
--8<-- "tests/algorithm_examples/blake.cpp:part"
```

[Try it in Compiler Explorer](ce:blake/part){ .md-button .try-it }

Only the bytes pushed count. An iterator takes any number of pushes before `finish()`: a file can be read and pushed
block by block.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/blake.html#example-part): a selection of
the file.

## BLAKE2b, as b2sum {#blake2b}

```cpp
--8<-- "tests/algorithm_examples/blake.cpp:blake2b"
```

[Try it in Compiler Explorer](ce:blake/blake2b){ .md-button .try-it }

The example of RFC 7693; `b2sum` prints the same.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/blake.html#example-blake2b).

## A MAC with a key {#keyed}

```cpp
--8<-- "tests/algorithm_examples/blake.cpp:keyed"
```

[Try it in Compiler Explorer](ce:blake/keyed){ .md-button .try-it }

The quark references the key: it must outlive the iterator. Python's `hashlib.blake2b(b"abc", key=bytes(range(64)))`
gives the same tag.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/blake.html#example-keyed): the key typed
into the Key row.

## BLAKE2sp {#blake2sp}

```cpp
--8<-- "tests/algorithm_examples/blake.cpp:blake2sp"
```

[Try it in Compiler Explorer](ce:blake/blake2sp){ .md-button .try-it }

The tree mode of BLAKE2s: not the BLAKE2s-256 of the same text.

## The original BLAKE {#blake}

```cpp
--8<-- "tests/algorithm_examples/blake.cpp:blake"
```

[Try it in Compiler Explorer](ce:blake/blake){ .md-button .try-it }

BLAKE-256, the hash of the SHA-3 competition: nothing in common with the BLAKE2s-256 of the same text.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/blake.html#example-blake).

## The empty input {#empty}

```cpp
--8<-- "tests/algorithm_examples/blake.cpp:empty"
```

[Try it in Compiler Explorer](ce:blake/empty){ .md-button .try-it }

A finished iterator with nothing pushed: the hash of an empty file.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/blake.html#example-empty): the run without
a selection.
