# Zstandard

`dataforge/compression/zstd.hpp`: Zstandard (RFC 8878), `.zst` files, through libzstd; link zstd.

One quark for both directions: `int8 | zstd(level, checksum, window_log, long_distance_matching) / int8` compresses,
`zstd() | int8` decompresses. An overload takes a dictionary first. When decompressing, `window_log` limits the memory a frame may
ask for: 128 MiB by default.


```cpp
--8<-- "tests/algorithm_examples/zstd.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/zstd.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [Zstandard reference](https://apps.otok-dev.com/hex/algorithms/en/zstd.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## A text compressed {#compress}

```cpp
--8<-- "tests/algorithm_examples/zstd.cpp:compress"
```

Level 3, with the checksum of the content.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/zstd.html#example-compress).

## Without the checksum {#nocheck}

```cpp
--8<-- "tests/algorithm_examples/zstd.cpp:nocheck"
```

The default of the quark.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/zstd.html#example-nocheck).

## And back {#decompress}

```cpp
--8<-- "tests/algorithm_examples/zstd.cpp:decompress"
```

A checksum that is there is always checked.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/zstd.html#example-decompress).

## Two frames in a row {#frames}

```cpp
--8<-- "tests/algorithm_examples/zstd.cpp:frames"
```

Any number of frames, skippable ones among them.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/zstd.html#example-frames).
