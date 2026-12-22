# LZMA

`dataforge/compression/lzma.hpp`: the `.xz` format (LZMA2) and the older `.lzma` through liblzma; link lzma.

`int8 | lzma2(preset, check) / int8` and `int8 | lzma1(preset) / int8` compress, `lzma2() | int8` and `lzma1() | int8`
decompress. The preset is 0 to 9, or'ed with `LZMA_PRESET_EXTREME`; `lzma2f` takes liblzma's string of filters.


```cpp
--8<-- "tests/algorithm_examples/lzma.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/lzma.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [LZMA reference](https://apps.otok-dev.com/hex/algorithms/en/lzma.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## A text compressed {#compress}

```cpp
--8<-- "tests/algorithm_examples/lzma.cpp:compress"
```

With the CRC-64 of the data, the default check.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/lzma.html#example-compress).

## A .xz file {#xz}

```cpp
--8<-- "tests/algorithm_examples/lzma.cpp:xz"
```

Concatenated `.xz` files are read as one.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/lzma.html#example-xz).

## A .lzma file {#lzma}

```cpp
--8<-- "tests/algorithm_examples/lzma.cpp:lzma"
```

This format has no checksum.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/lzma.html#example-lzma).
