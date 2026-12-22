# Deflate

`dataforge/compression/deflate.hpp`: DEFLATE (RFC 1951) and gzip (RFC 1952) through zlib; link zlib.

`int8 | deflated(gzip, buffer_size, level) / int8` compresses, `int8 | inflated(gzip) / int8` decompresses: `gzip` false is the
bare DEFLATE data. The level is 0 to 9, -1 the default. The input must end with the data: a truncated
stream or bytes after its end are an error. A gzip input may hold several members one after another, as `cat a.gz b.gz`
makes them: their data are joined.


```cpp
--8<-- "tests/algorithm_examples/deflate.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/deflate.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [Deflate reference](https://apps.otok-dev.com/hex/algorithms/en/deflate.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## A text compressed {#deflate}

```cpp
--8<-- "tests/algorithm_examples/deflate.cpp:deflate"
```

[Try it in Compiler Explorer](ce:deflate/deflate){ .md-button .try-it }

The bare data, without a header.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/deflate.html#example-deflate).

## And back {#inflate}

```cpp
--8<-- "tests/algorithm_examples/deflate.cpp:inflate"
```

[Try it in Compiler Explorer](ce:deflate/inflate){ .md-button .try-it }

The input may come in pieces of any size.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/deflate.html#example-inflate).

## A .gz file {#gzip}

```cpp
--8<-- "tests/algorithm_examples/deflate.cpp:gzip"
```

[Try it in Compiler Explorer](ce:deflate/gzip){ .md-button .try-it }

The header is skipped, the CRC-32 and the length are checked.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/deflate.html#example-gzip).

## A file inside a ZIP archive {#zip}

```cpp
--8<-- "tests/algorithm_examples/deflate.cpp:zip"
```

[Try it in Compiler Explorer](ce:deflate/zip){ .md-button .try-it }

The data after the entry's local header, 30 bytes, and its name, 5 bytes.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/deflate.html#example-zip).

## Data of a PNG or PDF {#zlib}

```cpp
--8<-- "tests/algorithm_examples/deflate.cpp:zlib"
```

[Try it in Compiler Explorer](ce:deflate/zlib){ .md-button .try-it }

The zlib format (RFC 1950): 2 bytes before the data, the Adler-32 of 4 bytes after them.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/deflate.html#example-zlib).
