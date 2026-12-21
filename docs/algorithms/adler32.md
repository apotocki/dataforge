# Adler-32

A 32-bit checksum by Mark Adler (RFC 1950): two 16-bit sums modulo 65521, **A** (1 plus the bytes) and **B** (the
sum of the A values after each byte); the checksum is `B × 65536 + A`. zlib streams and PNG images carry it after
their data.

The quark `adler32` takes bytes (`int8`) and gives one `uint32_t` when the iterator is finished.

```cpp
--8<-- "tests/algorithm_examples/adler32.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/adler32.cpp`), so it compiles and gives the
result shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [Adler-32 reference](https://apps.otok-dev.com/hex/algorithms/en/adler32.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>

## The checksum of a text {#text}

```cpp
--8<-- "tests/algorithm_examples/adler32.cpp:text"
```

[Try it in Compiler Explorer](ce:adler32/text){ .md-button .try-it }

In one statement: the iterator takes the text and is finished right away.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/adler32.html#example-text): it shows the
result as `0x11E6 0398`.

## The checksum of a part of a file {#part}

```cpp
--8<-- "tests/algorithm_examples/adler32.cpp:part"
```

[Try it in Compiler Explorer](ce:adler32/part){ .md-button .try-it }

Only the bytes pushed count. An iterator takes any number of pushes before `finish()`: a file can be read and pushed
block by block.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/adler32.html#example-part): a selection
of the file.

## The empty input {#empty}

```cpp
--8<-- "tests/algorithm_examples/adler32.cpp:empty"
```

[Try it in Compiler Explorer](ce:adler32/empty){ .md-button .try-it }

Nothing pushed gives the start value: a quick check of an implementation.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/adler32.html#example-empty).
