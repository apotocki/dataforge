# RIPEMD

The hashes of `dataforge/hashes/ripemd.hpp`: `ripemd160` (ISO/IEC 10118-3, the hash of Bitcoin addresses - the
RIPEMD-160 of a key's SHA-256), `ripemd128`, `ripemd256` and `ripemd320`. RIPEMD-256 and -320 only give a longer value,
their security is that of RIPEMD-128 and -160; each size is a hash of its own.

A hash quark takes bytes (`int8`) and gives its bytes when the iterator is finished; `| base16l` turns them into hex
digits in lower case, the line `openssl dgst -ripemd160` prints (`base16u`: upper case), and without it the bytes
themselves come out (into a `std::vector<uint8_t>`, an array).

```cpp
--8<-- "tests/algorithm_examples/ripemd.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/ripemd.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [RIPEMD reference](https://apps.otok-dev.com/hex/algorithms/en/ripemd.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>

## The hash of a text {#abc}

```cpp
--8<-- "tests/algorithm_examples/ripemd.cpp:abc"
```

[Try it in Compiler Explorer](ce:ripemd/abc){ .md-button .try-it }

An example of the authors' test vectors, a quick check of an implementation.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/ripemd.html#example-abc): the hash opens
there in a new tab, its 20 bytes `8E B2 08 F7 …`.

## The hash of a part of a file {#part}

```cpp
--8<-- "tests/algorithm_examples/ripemd.cpp:part"
```

[Try it in Compiler Explorer](ce:ripemd/part){ .md-button .try-it }

Only the bytes pushed count. An iterator takes any number of pushes before `finish()`: a file can be read and pushed
block by block.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/ripemd.html#example-part): a selection of
the file.

## RIPEMD-128 {#ripemd128}

```cpp
--8<-- "tests/algorithm_examples/ripemd.cpp:ripemd128"
```

[Try it in Compiler Explorer](ce:ripemd/ripemd128){ .md-button .try-it }

A shorter size isn't the beginning of a longer one: each has its own initial values and rounds.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/ripemd.html#example-ripemd128).

## RIPEMD-320 {#ripemd320}

```cpp
--8<-- "tests/algorithm_examples/ripemd.cpp:ripemd320"
```

[Try it in Compiler Explorer](ce:ripemd/ripemd320){ .md-button .try-it }

40 bytes, as secure as RIPEMD-160, only longer.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/ripemd.html#example-ripemd320).

## The empty input {#empty}

```cpp
--8<-- "tests/algorithm_examples/ripemd.cpp:empty"
```

[Try it in Compiler Explorer](ce:ripemd/empty){ .md-button .try-it }

A finished iterator with nothing pushed: the hash of an empty file.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/ripemd.html#example-empty): the run without
a selection.
