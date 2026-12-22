# Base32

`dataforge/base_xx/base32.hpp`: 5 bytes as 8 digits, in four alphabets.

- `base32` - RFC 4648, `A-Z 2-7`, padded with `=`; `base32hex` - its other alphabet, `0-9 A-V`, padded too;
- `base32cf` - Crockford's, `0-9 A-Z` without I, L, O and U; `zbase32` - z-base-32; both without padding.

`int8 | base32` encodes, `base32 | int8` decodes. Decoding is strict: `base32` and `base32hex` take capital letters and
want the padding, `zbase32` takes small letters; `base32cf` takes both, reads I and L as 1 and O as 0 and skips hyphens.
Anything else throws; `base32_weh(handler)` and its kin take an error handler of your own instead.


```cpp
--8<-- "tests/algorithm_examples/base32.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/base32.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [Base32 reference](https://apps.otok-dev.com/hex/algorithms/en/base32.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## Encoding a text {#text}

```cpp
--8<-- "tests/algorithm_examples/base32.cpp:text"
```

[Try it in Compiler Explorer](ce:base32/text){ .md-button .try-it }

The `=` fill the text up to a multiple of 8 digits.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/base32.html#example-text).

## The HEX alphabet {#hex}

```cpp
--8<-- "tests/algorithm_examples/base32.cpp:hex"
```

[Try it in Compiler Explorer](ce:base32/hex){ .md-button .try-it }

The digits 0-9 and A-V: the texts sort as their data do.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/base32.html#example-hex).

## A code to be typed {#crockford}

```cpp
--8<-- "tests/algorithm_examples/base32.cpp:crockford"
```

[Try it in Compiler Explorer](ce:base32/crockford){ .md-button .try-it }

No padding, no I, L, O and U.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/base32.html#example-crockford).

## A typed code decoded {#typed}

```cpp
--8<-- "tests/algorithm_examples/base32.cpp:typed"
```

[Try it in Compiler Explorer](ce:base32/typed){ .md-button .try-it }

Both cases are read, I and L as 1, O as 0; hyphens are skipped.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/base32.html#example-typed).

## z-base-32 {#zbase32}

```cpp
--8<-- "tests/algorithm_examples/base32.cpp:zbase32"
```

[Try it in Compiler Explorer](ce:base32/zbase32){ .md-button .try-it }

The digits easiest to read come most often.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/base32.html#example-zbase32).

## Decoding {#decode}

```cpp
--8<-- "tests/algorithm_examples/base32.cpp:decode"
```

[Try it in Compiler Explorer](ce:base32/decode){ .md-button .try-it }

Without the `=` it throws; so does a small letter.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/base32.html#example-decode).

## The secret of an authenticator app {#secret}

```cpp
--8<-- "tests/algorithm_examples/base32.cpp:secret"
```

[Try it in Compiler Explorer](ce:base32/secret){ .md-button .try-it }

A chain decodes and encodes at once: Base32 text to hex text.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/base32.html#example-secret): a selection of
the file.
