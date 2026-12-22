# Bitwise Operations

`dataforge/basic/bitwise.hpp`: AND, OR, addition and subtraction with a repeated key, NOT, shifts and rotations of the bits.

`int8 | and_key(key) / int8`, and `or_key`, `add_key`, `sub_key`, `not_bits`, `shl_bits`, `shr_bits`, `rol_bits`, `ror_bits` in
the same place; `xor_key` is there too. The shifts and rotations take 0 to 7 bits and work in each byte, or with
`bit_scope::data` along the whole data. `bitwise_qrk` takes the operation at run time. An empty key throws.


```cpp
--8<-- "tests/algorithm_examples/bitwise.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/bitwise.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [Bitwise Operations reference](https://apps.otok-dev.com/hex/algorithms/en/bitwise.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## AND: the parity bit cleared {#parity}

```cpp
--8<-- "tests/algorithm_examples/bitwise.cpp:parity"
```

[Try it in Compiler Explorer](ce:bitwise/parity){ .md-button .try-it }

The key is repeated along the data: one byte is a mask of every byte. The quark refers to it, so it must live until the converter is made.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/bitwise.html#example-parity).

## OR: capital letters made small {#lower}

```cpp
--8<-- "tests/algorithm_examples/bitwise.cpp:lower"
```

[Try it in Compiler Explorer](ce:bitwise/lower){ .md-button .try-it }

The space is `0x20`, the bit that makes a small letter of an ASCII capital.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/bitwise.html#example-lower).

## SUB: a key of several bytes {#sub}

```cpp
--8<-- "tests/algorithm_examples/bitwise.cpp:sub"
```

[Try it in Compiler Explorer](ce:bitwise/sub){ .md-button .try-it }

Modulo 256; `add_key` with the same key gives the input back, and so does the reverse chain, `int8 / sub_key(key) | int8`.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/bitwise.html#example-sub).

## NOT: inverted bytes {#invert}

```cpp
--8<-- "tests/algorithm_examples/bitwise.cpp:invert"
```

[Try it in Compiler Explorer](ce:bitwise/invert){ .md-button .try-it }

Its own reverse.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/bitwise.html#example-invert).

## ROR: the bits of each byte rotated {#rotate}

```cpp
--8<-- "tests/algorithm_examples/bitwise.cpp:rotate"
```

[Try it in Compiler Explorer](ce:bitwise/rotate){ .md-button .try-it }

The input was made by `rol_bits(3)`.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/bitwise.html#example-rotate).

## SHL: a stream that starts one bit late {#stream}

```cpp
--8<-- "tests/algorithm_examples/bitwise.cpp:stream"
```

[Try it in Compiler Explorer](ce:bitwise/stream){ .md-button .try-it }

`bit_scope::data` takes the data as one row of bits, the highest bit of the first byte first; here the text is `Hello`.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/bitwise.html#example-stream).
