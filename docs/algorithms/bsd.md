# BSD checksum

The 16-bit checksum of the Unix `sum` command (`sum -r`, the default of GNU and BSD `sum`; `cksum -o 1` on the BSDs).
It starts at 0; before each byte is added, the sum is rotated right by one bit, and it is kept modulo 65536. `sum`
prints it in decimal.

The quark `bsd_checksum` takes bytes (`int8`) and gives one 16-bit value when the iterator is finished.

```cpp
--8<-- "tests/algorithm_examples/bsd.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/bsd.cpp`), so it compiles and gives the
result shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [BSD checksum reference](https://apps.otok-dev.com/hex/algorithms/en/bsd.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>

## The checksum of a text {#text}

```cpp
--8<-- "tests/algorithm_examples/bsd.cpp:text"
```

[Try it in Compiler Explorer](ce:bsd/text){ .md-button .try-it }

In one statement: the iterator takes the text and is finished right away. For a file with this text `sum` prints
`15816 1`: the checksum in decimal and the size in 1 KiB blocks.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/bsd.html#example-text).

## The checksum of a part of a file {#part}

```cpp
--8<-- "tests/algorithm_examples/bsd.cpp:part"
```

[Try it in Compiler Explorer](ce:bsd/part){ .md-button .try-it }

Only the bytes pushed count. An iterator takes any number of pushes before `finish()`: a file can be read and pushed
block by block.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/bsd.html#example-part): a selection
of the file.

## The order of the bytes {#order}

```cpp
--8<-- "tests/algorithm_examples/bsd.cpp:order"
```

[Try it in Compiler Explorer](ce:bsd/order){ .md-button .try-it }

The rotation before each byte makes the order count: `a` (0x61) is rotated before `b` (0x62) is added, and its
lowest bit goes to the top. A plain sum of the bytes would give 0x00C3 for both.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/bsd.html#example-order).

## The empty input {#empty}

```cpp
--8<-- "tests/algorithm_examples/bsd.cpp:empty"
```

[Try it in Compiler Explorer](ce:bsd/empty){ .md-button .try-it }

Nothing pushed gives the start value: a quick check of an implementation.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/bsd.html#example-empty).
