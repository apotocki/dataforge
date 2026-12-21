# Whirlpool

The hash of `dataforge/hashes/whirlpool.hpp`: `whirlpool`, the final version (2003) of Rijmen and Barreto's 64-byte hash
of ISO/IEC 10118-3, built on a 512-bit AES-like block cipher. The earlier Whirlpool-0 and Whirlpool-T give other
hashes.

A hash quark takes bytes (`int8`) and gives its bytes when the iterator is finished; `| base16l` turns them into hex
digits in lower case, the line `rhash --whirlpool` prints (`base16u`: upper case), and without it the bytes
themselves come out (into a `std::vector<uint8_t>`, an array).

```cpp
--8<-- "tests/algorithm_examples/whirlpool.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/whirlpool.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [Whirlpool reference](https://apps.otok-dev.com/hex/algorithms/en/whirlpool.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## The hash of a text {#abc}

```cpp
--8<-- "tests/algorithm_examples/whirlpool.cpp:abc"
```

[Try it in Compiler Explorer](ce:whirlpool/abc){ .md-button .try-it }

An example of the ISO/IEC 10118-3 test vectors, a quick check of an implementation.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/whirlpool.html#example-abc): the hash opens
there in a new tab, its 64 bytes `4E 24 48 A4 …`.

## The hash of a part of a file {#part}

```cpp
--8<-- "tests/algorithm_examples/whirlpool.cpp:part"
```

[Try it in Compiler Explorer](ce:whirlpool/part){ .md-button .try-it }

Only the bytes pushed count. An iterator takes any number of pushes before `finish()`: a file can be read and pushed
block by block.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/whirlpool.html#example-part): a selection of
the file.

## A sentence {#fox}

```cpp
--8<-- "tests/algorithm_examples/whirlpool.cpp:fox"
```

[Try it in Compiler Explorer](ce:whirlpool/fox){ .md-button .try-it }

The example most references give.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/whirlpool.html#example-fox).

## The empty input {#empty}

```cpp
--8<-- "tests/algorithm_examples/whirlpool.cpp:empty"
```

[Try it in Compiler Explorer](ce:whirlpool/empty){ .md-button .try-it }

A finished iterator with nothing pushed: the hash of an empty file.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/whirlpool.html#example-empty): the run without
a selection.
