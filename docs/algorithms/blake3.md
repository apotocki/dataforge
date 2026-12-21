# BLAKE3

The hash of `dataforge/hashes/blake3.hpp`, in its three modes: `blake3(size)` the hash, `blake3_keyed(key, size)` the
keyed hash (a MAC under a 32-byte key), `blake3_derive_key(context, size)` the key derivation (the input is the key
material, the context a fixed text naming the purpose). `size` is the output in bytes, 32 by default, any length: a
shorter output is the beginning of a longer one. The quarks reference the key and the context: they must outlive the
iterator.

A hash quark takes bytes (`int8`) and gives its bytes when the iterator is finished; `| base16l` turns them into hex
digits in lower case, the line `b3sum` prints (`base16u`: upper case), and without it the bytes themselves come out
(into a `std::vector<uint8_t>`, an array).

```cpp
--8<-- "tests/algorithm_examples/blake3.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/blake3.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [BLAKE3 reference](https://apps.otok-dev.com/hex/algorithms/en/blake3.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>

## The hash of a text {#abc}

```cpp
--8<-- "tests/algorithm_examples/blake3.cpp:abc"
```

[Try it in Compiler Explorer](ce:blake3/abc){ .md-button .try-it }

`b3sum` prints the same.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/blake3.html#example-abc): the hash opens
there in a new tab, its 32 bytes `64 37 B3 AC …`.

## The hash of a part of a file {#part}

```cpp
--8<-- "tests/algorithm_examples/blake3.cpp:part"
```

[Try it in Compiler Explorer](ce:blake3/part){ .md-button .try-it }

Only the bytes pushed count. An iterator takes any number of pushes before `finish()`: a file can be read and pushed
block by block.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/blake3.html#example-part): a selection of
the file.

## A longer output {#long}

```cpp
--8<-- "tests/algorithm_examples/blake3.cpp:long"
```

[Try it in Compiler Explorer](ce:blake3/long){ .md-button .try-it }

64 bytes, `b3sum --length 64`: the first 32 are the hash of the first example.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/blake3.html#example-long).

## A MAC with a key {#keyed}

```cpp
--8<-- "tests/algorithm_examples/blake3.cpp:keyed"
```

[Try it in Compiler Explorer](ce:blake3/keyed){ .md-button .try-it }

With another key the tag is wholly different, and nothing like the plain hash.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/blake3.html#example-keyed): the key typed
into the Key row.

## Deriving a key {#derive}

```cpp
--8<-- "tests/algorithm_examples/blake3.cpp:derive"
```

[Try it in Compiler Explorer](ce:blake3/derive){ .md-button .try-it }

Another context gives another key from the same material.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/blake3.html#example-derive): the context
typed as text into the Info row.

## The empty input {#empty}

```cpp
--8<-- "tests/algorithm_examples/blake3.cpp:empty"
```

[Try it in Compiler Explorer](ce:blake3/empty){ .md-button .try-it }

A finished iterator with nothing pushed: the hash of an empty file.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/blake3.html#example-empty): the run without
a selection.
