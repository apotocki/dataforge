# SHAKE

The extendable-output functions of `dataforge/hashes/sha3.hpp`: SHAKE128 and SHAKE256 of FIPS 202, `shake_128(bits)`
and `shake_256(bits)` with the size of the output in bits. The output may be of any length, a shorter one is the
beginning of a longer one.

A quark takes bytes (`int8`) and gives its bytes when the iterator is finished; `| base16l` turns them into hex
digits in lower case (`base16u`: upper case), and without it the bytes themselves come out (into a
`std::vector<uint8_t>`, an array).

```cpp
--8<-- "tests/algorithm_examples/shake.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/shake.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [SHAKE reference](https://apps.otok-dev.com/hex/algorithms/en/shake.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## The output of a text {#abc}

```cpp
--8<-- "tests/algorithm_examples/shake.cpp:abc"
```

[Try it in Compiler Explorer](ce:shake/abc){ .md-button .try-it }

32 bytes of SHAKE128, as Python's `hashlib` gives them.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/shake.html#example-abc): the output opens
there in a new tab, its 32 bytes `58 81 09 2D …`.

## The output of a part of a file {#part}

```cpp
--8<-- "tests/algorithm_examples/shake.cpp:part"
```

[Try it in Compiler Explorer](ce:shake/part){ .md-button .try-it }

Only the bytes pushed count. An iterator takes any number of pushes before `finish()`: a file can be read and pushed
block by block.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/shake.html#example-part): a selection of
the file.

## SHAKE256 {#shake256}

```cpp
--8<-- "tests/algorithm_examples/shake.cpp:shake256"
```

[Try it in Compiler Explorer](ce:shake/shake256){ .md-button .try-it }

64 bytes of SHAKE256: another function than SHAKE128, its output wholly different.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/shake.html#example-shake256).

## A shorter output {#shorter}

```cpp
--8<-- "tests/algorithm_examples/shake.cpp:shorter"
```

[Try it in Compiler Explorer](ce:shake/shorter){ .md-button .try-it }

The first 32 bytes of the previous example: a shorter output is the beginning of a longer one.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/shake.html#example-shorter).

## The empty input {#empty}

```cpp
--8<-- "tests/algorithm_examples/shake.cpp:empty"
```

[Try it in Compiler Explorer](ce:shake/empty){ .md-button .try-it }

A finished iterator with nothing pushed: the output of an empty file.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/shake.html#example-empty): the run without
a selection.
