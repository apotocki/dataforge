# Kupyna

The hashes of `dataforge/hashes/kupyna.hpp`: Kupyna of the Ukrainian standard DSTU 7564:2014, `kupyna256`,
`kupyna384`, `kupyna512`, and `kupyna(bits)` for any size of 8 to 512 bits, a multiple of 8. A size up to 256 bits is
the end of a 512-bit state, a larger one the end of a 1024-bit state: `kupyna(48)` is the last 6 bytes of
`kupyna256`, `kupyna384` the last 48 bytes of `kupyna512`.

A hash quark takes bytes (`int8`) and gives its bytes when the iterator is finished; `| base16l` turns them into hex
digits in lower case (`base16u`: upper case), and without it the bytes themselves come out (into a
`std::vector<uint8_t>`, an array).

```cpp
--8<-- "tests/algorithm_examples/kupyna.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/kupyna.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [Kupyna reference](https://apps.otok-dev.com/hex/algorithms/en/kupyna.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## The example of the standard {#m64}

```cpp
--8<-- "tests/algorithm_examples/kupyna.cpp:m64"
```

[Try it in Compiler Explorer](ce:kupyna/m64){ .md-button .try-it }

The first example of DSTU 7564:2014, the 64 bytes `00 01 02 … 3F`.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/kupyna.html#example-m64): the hash opens
there in a new tab, its 32 bytes `08 F4 EE 6F …`.

## The hash of a part of a file {#part}

```cpp
--8<-- "tests/algorithm_examples/kupyna.cpp:part"
```

[Try it in Compiler Explorer](ce:kupyna/part){ .md-button .try-it }

Only the bytes pushed count. An iterator takes any number of pushes before `finish()`: a file can be read and pushed
block by block.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/kupyna.html#example-part): a selection of
the file.

## Kupyna-512 {#m128}

```cpp
--8<-- "tests/algorithm_examples/kupyna.cpp:m128"
```

[Try it in Compiler Explorer](ce:kupyna/m128){ .md-button .try-it }

An example of the standard: 128 bytes, one block of the 1024-bit state.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/kupyna.html#example-m128).

## Kupyna-384 {#m95}

```cpp
--8<-- "tests/algorithm_examples/kupyna.cpp:m95"
```

[Try it in Compiler Explorer](ce:kupyna/m95){ .md-button .try-it }

An example of the standard: an input of 95 bytes, not a whole block.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/kupyna.html#example-m95).

## One byte {#ff}

```cpp
--8<-- "tests/algorithm_examples/kupyna.cpp:ff"
```

[Try it in Compiler Explorer](ce:kupyna/ff){ .md-button .try-it }

An example of the standard: the padding fills the rest of the block.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/kupyna.html#example-ff).

## The empty input {#empty}

```cpp
--8<-- "tests/algorithm_examples/kupyna.cpp:empty"
```

[Try it in Compiler Explorer](ce:kupyna/empty){ .md-button .try-it }

A finished iterator with nothing pushed: the hash of an empty file.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/kupyna.html#example-empty): the run without
a selection.
