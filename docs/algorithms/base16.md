# Base16

`dataforge/base_xx/base16.hpp`: the hexadecimal notation, two digits a byte (RFC 4648).

- `int8 | base16u` encodes with the digits A to F in upper case, `int8 | base16l` in lower case;
- `base16u | int8` decodes, and so does `base16l | int8`: both take both cases.

A character that isn't a digit (a space, a line break) and an odd number of digits throw; `base16(upper, handler)` takes
an error handler of your own instead.


```cpp
--8<-- "tests/algorithm_examples/base16.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/base16.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [Base16 reference](https://apps.otok-dev.com/hex/algorithms/en/base16.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## Encoding a text {#text}

```cpp
--8<-- "tests/algorithm_examples/base16.cpp:text"
```

[Try it in Compiler Explorer](ce:base16/text){ .md-button .try-it }

`base16u` writes the digits A to F in upper case.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/base16.html#example-text).

## Lower case {#lower}

```cpp
--8<-- "tests/algorithm_examples/base16.cpp:lower"
```

[Try it in Compiler Explorer](ce:base16/lower){ .md-button .try-it }

`base16l` writes them in lower case.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/base16.html#example-lower).

## Bytes that aren't text {#binary}

```cpp
--8<-- "tests/algorithm_examples/base16.cpp:binary"
```

[Try it in Compiler Explorer](ce:base16/binary){ .md-button .try-it }

Any span of bytes can be pushed.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/base16.html#example-binary): a selection of
the file.

## Decoding {#decode}

```cpp
--8<-- "tests/algorithm_examples/base16.cpp:decode"
```

[Try it in Compiler Explorer](ce:base16/decode){ .md-button .try-it }

The same quark on the left of `int8` decodes.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/base16.html#example-decode).

## A printed hash as bytes {#digest}

```cpp
--8<-- "tests/algorithm_examples/base16.cpp:digest"
```

[Try it in Compiler Explorer](ce:base16/digest){ .md-button .try-it }

Both cases are decoded by both quarks.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/base16.html#example-digest).

## Digits inside a text {#part}

```cpp
--8<-- "tests/algorithm_examples/base16.cpp:part"
```

[Try it in Compiler Explorer](ce:base16/part){ .md-button .try-it }

A character that isn't a digit and an odd number of digits throw.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/base16.html#example-part): a selection of
the file.
