# Adler-32

A 32-bit checksum by Mark Adler (RFC 1950): two 16-bit sums modulo 65521, **A** (1 plus the bytes) and **B** (the
sum of the A values after each byte); the checksum is `B × 65536 + A`. zlib streams and PNG images carry it after
their data.

The quark `adler32` takes bytes (`int8`) and gives one `uint32_t` when the iterator is finished.

```cpp
--8<-- "tests/algorithm_examples/adler32.cpp:includes"
```

The examples are those of [Otok Hex's Adler-32 page](https://apps.otok-dev.com/hex/algorithms/en/adler32.html): the same
inputs, the same results. Each one is a test of dataforge (`tests/algorithm_examples/adler32.cpp`).

## The checksum of a text {#text}

```cpp
--8<-- "tests/algorithm_examples/adler32.cpp:text"
```

In one statement: the iterator takes the text and is finished right away.
[In Otok Hex](https://apps.otok-dev.com/hex/algorithms/en/adler32.html#example-text) the result is shown as
`0x11E6 0398`.

## The checksum of a part of a file {#part}

```cpp
--8<-- "tests/algorithm_examples/adler32.cpp:part"
```

Only the bytes pushed count. An iterator takes any number of pushes before `finish()`: a file can be read and pushed
block by block. [In Otok Hex](https://apps.otok-dev.com/hex/algorithms/en/adler32.html#example-part).

## The empty input {#empty}

```cpp
--8<-- "tests/algorithm_examples/adler32.cpp:empty"
```

Nothing pushed gives the start value: a quick check of an implementation.
[In Otok Hex](https://apps.otok-dev.com/hex/algorithms/en/adler32.html#example-empty).
