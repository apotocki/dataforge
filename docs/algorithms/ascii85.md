# Ascii85

`dataforge/base_xx/ascii85.hpp`: 4 bytes as 5 digits, the characters from `!` to `u`; the ASCII85Decode of PDF and
PostScript.

- `ascii85` - four zero bytes are a `z`; `ascii85_with_y` - and four spaces a `y`, as btoa writes them.

`int8 | ascii85` encodes, in one line without the marks `<~` and `~>`; `ascii85 | int8` decodes. Decoding skips spaces and
line breaks and takes the text with the marks or without them; any other character throws. `ascii85_weh(y, handler)` takes an error handler of your own
instead.


```cpp
--8<-- "tests/algorithm_examples/ascii85.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/ascii85.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [Ascii85 reference](https://apps.otok-dev.com/hex/algorithms/en/ascii85.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## Encoding a text {#text}

```cpp
--8<-- "tests/algorithm_examples/ascii85.cpp:text"
```

[Try it in Compiler Explorer](ce:ascii85/text){ .md-button .try-it }

Four bytes give five digits.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/ascii85.html#example-text).

## A length that isn't a multiple of 4 {#tail}

```cpp
--8<-- "tests/algorithm_examples/ascii85.cpp:tail"
```

[Try it in Compiler Explorer](ce:ascii85/tail){ .md-button .try-it }

One, two or three bytes left at the end give two, three or four digits.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/ascii85.html#example-tail).

## Zero bytes {#zeros}

```cpp
--8<-- "tests/algorithm_examples/ascii85.cpp:zeros"
```

[Try it in Compiler Explorer](ce:ascii85/zeros){ .md-button .try-it }

The `z` stands for a whole group of four.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/ascii85.html#example-zeros).

## Spaces as y {#spaces}

```cpp
--8<-- "tests/algorithm_examples/ascii85.cpp:spaces"
```

[Try it in Compiler Explorer](ce:ascii85/spaces){ .md-button .try-it }

The abbreviation of btoa; PostScript and PDF do not have it.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/ascii85.html#example-spaces).

## Decoding {#decode}

```cpp
--8<-- "tests/algorithm_examples/ascii85.cpp:decode"
```

[Try it in Compiler Explorer](ce:ascii85/decode){ .md-button .try-it }

Spaces and line breaks are skipped.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/ascii85.html#example-decode).

## A stream of a PDF file {#pdf}

```cpp
--8<-- "tests/algorithm_examples/ascii85.cpp:pdf"
```

[Try it in Compiler Explorer](ce:ascii85/pdf){ .md-button .try-it }

The mark `~>` may be given with the text or left out.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/ascii85.html#example-pdf): a selection of
the file.
