# LZ4

`dataforge/compression/lz4.hpp`: the LZ4 Frame format, `.lz4` files, through liblz4; link lz4.

One quark for both directions: `int8 | lz4(level) / int8` compresses, `lz4() | int8` decompresses. The level is 0 to 12, the higher
ones LZ4 HC; the further parameters set the block size, linked blocks and the checksums.


```cpp
--8<-- "tests/algorithm_examples/lz4.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/lz4.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [LZ4 reference](https://apps.otok-dev.com/hex/algorithms/en/lz4.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## A text compressed {#compress}

```cpp
--8<-- "tests/algorithm_examples/lz4.cpp:compress"
```

The block in the frame is 15 bytes long.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/lz4.html#example-compress).

## And back {#decompress}

```cpp
--8<-- "tests/algorithm_examples/lz4.cpp:decompress"
```

The parameters are read from the frame.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/lz4.html#example-decompress).

## Two frames in a row {#frames}

```cpp
--8<-- "tests/algorithm_examples/lz4.cpp:frames"
```

Their contents follow one another.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/lz4.html#example-frames).
