# Base64

`dataforge/base_xx/base64.hpp`: 3 bytes as 4 digits, `A-Z a-z 0-9 + /`, padded with `=` (RFC 4648).

`int8 | base64` encodes, in one line; `base64 | int8` decodes. `base64f(c)` pads with another character. Decoding takes the
URL-safe digits `-` and `_` too, skips spaces and line breaks, and the padding may be left out; anything else throws.
`base64_weh(handler)` takes an error handler of your own instead.


```cpp
--8<-- "tests/algorithm_examples/base64.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/base64.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [Base64 reference](https://apps.otok-dev.com/hex/algorithms/en/base64.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## Encoding a text {#text}

```cpp
--8<-- "tests/algorithm_examples/base64.cpp:text"
```

[Try it in Compiler Explorer](ce:base64/text){ .md-button .try-it }

Three bytes give four digits.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/base64.html#example-text).

## The = at the end {#padding}

```cpp
--8<-- "tests/algorithm_examples/base64.cpp:padding"
```

[Try it in Compiler Explorer](ce:base64/padding){ .md-button .try-it }

Two digits and `==` for one byte, three and `=` for two.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/base64.html#example-padding).

## Decoding {#decode}

```cpp
--8<-- "tests/algorithm_examples/base64.cpp:decode"
```

[Try it in Compiler Explorer](ce:base64/decode){ .md-button .try-it }

The `==` may be left out; spaces and line breaks are skipped.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/base64.html#example-decode).

## A password in an HTTP header {#auth}

```cpp
--8<-- "tests/algorithm_examples/base64.cpp:auth"
```

[Try it in Compiler Explorer](ce:base64/auth){ .md-button .try-it }

Base64 hides nothing.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/base64.html#example-auth): a selection of
the file.

## A picture inside a web page {#dataurl}

```cpp
--8<-- "tests/algorithm_examples/base64.cpp:dataurl"
```

[Try it in Compiler Explorer](ce:base64/dataurl){ .md-button .try-it }

A chain decodes and encodes at once: Base64 text to hex text.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/base64.html#example-dataurl).

## The header of a JSON Web Token {#jwt}

```cpp
--8<-- "tests/algorithm_examples/base64.cpp:jwt"
```

[Try it in Compiler Explorer](ce:base64/jwt){ .md-button .try-it }

The token is in base64url, without padding: `base64` reads it as well.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/base64.html#example-jwt).
