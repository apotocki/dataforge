# SM3

The hash of `dataforge/hashes/sm3.hpp`: SM3 of GB/T 32905-2016 and ISO/IEC 10118-3, the 32-byte hash of China's
commercial cryptography (SM2, TLS's RFC 8998, TPM 2.0), built as SHA-256 is.

A hash quark takes bytes (`int8`) and gives its bytes when the iterator is finished; `| base16l` turns them into hex
digits in lower case, the line `openssl dgst -sm3` prints (`base16u`: upper case), and without it the bytes
themselves come out (into a `std::vector<uint8_t>`, an array).

```cpp
--8<-- "tests/algorithm_examples/sm3.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/sm3.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [SM3 reference](https://apps.otok-dev.com/hex/algorithms/en/sm3.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## The hash of a text {#abc}

```cpp
--8<-- "tests/algorithm_examples/sm3.cpp:abc"
```

[Try it in Compiler Explorer](ce:sm3/abc){ .md-button .try-it }

The first example of the standard, a quick check of an implementation.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/sm3.html#example-abc): the hash opens
there in a new tab, its 32 bytes `66 C7 F0 F4 …`.

## The hash of a part of a file {#part}

```cpp
--8<-- "tests/algorithm_examples/sm3.cpp:part"
```

[Try it in Compiler Explorer](ce:sm3/part){ .md-button .try-it }

Only the bytes pushed count. An iterator takes any number of pushes before `finish()`: a file can be read and pushed
block by block.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/sm3.html#example-part): a selection of
the file.

## A whole block {#block}

```cpp
--8<-- "tests/algorithm_examples/sm3.cpp:block"
```

[Try it in Compiler Explorer](ce:sm3/block){ .md-button .try-it }

The second example of the standard: 64 bytes fill a block, so the padding takes a second one.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/sm3.html#example-block).

## The empty input {#empty}

```cpp
--8<-- "tests/algorithm_examples/sm3.cpp:empty"
```

[Try it in Compiler Explorer](ce:sm3/empty){ .md-button .try-it }

A finished iterator with nothing pushed: the hash of an empty file.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/sm3.html#example-empty): the run without
a selection.
