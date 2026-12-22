# BZIP2

`dataforge/compression/bzip2.hpp`: the `.bz2` format through libbzip2; link bz2.

One quark for both directions: `int8 | bzip2(buffer_size, block_size100k, work_factor) / int8` compresses, `bzip2() | int8`
decompresses. The block size is 1 to 9, times 100 000 bytes; the work factor changes the time only.


```cpp
--8<-- "tests/algorithm_examples/bzip2.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/bzip2.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [BZIP2 reference](https://apps.otok-dev.com/hex/algorithms/en/bzip2.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## A text compressed {#compress}

```cpp
--8<-- "tests/algorithm_examples/bzip2.cpp:compress"
```

Blocks of 900 000 bytes by default.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/bzip2.html#example-compress).

## And back {#decompress}

```cpp
--8<-- "tests/algorithm_examples/bzip2.cpp:decompress"
```

The block size is read from the data.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/bzip2.html#example-decompress).

## A smaller block {#block}

```cpp
--8<-- "tests/algorithm_examples/bzip2.cpp:block"
```

The fourth byte, `31`, is the block size.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/bzip2.html#example-block).
