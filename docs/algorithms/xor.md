# XOR

`dataforge/basic/bitwise.hpp`: XOR with a repeated key, and the differential schemes of CyberChef.

`int8 | xor_key(key, scheme, null_preserving) / int8` encrypts, `int8 / xor_key(...) | int8` decrypts; with the
standard scheme the two do the same. The key has any number of bytes. The schemes are `xor_scheme::standard`,
`input_differential`, `output_differential` and `cascade`, which needs no key. With `null_preserving` a byte that is 0
or equal to its byte of the key stays as it is.

XOR is no protection: a known piece of the data gives the key. To protect data take [AES](aes.md). The other
operations on bits are on the page [Bitwise](bitwise.md).


```cpp
--8<-- "tests/algorithm_examples/xor.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/xor.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [XOR reference](https://apps.otok-dev.com/hex/algorithms/en/xor.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## A sentence encrypted {#encrypt}

```cpp
--8<-- "tests/algorithm_examples/xor.cpp:encrypt"
```

[Try it in Compiler Explorer](ce:xor/encrypt){ .md-button .try-it }

The key is the text `Key`.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/xor.html#example-encrypt).

## And back {#decrypt}

```cpp
--8<-- "tests/algorithm_examples/xor.cpp:decrypt"
```

[Try it in Compiler Explorer](ce:xor/decrypt){ .md-button .try-it }

The same quark with the slash on its other side.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/xor.html#example-decrypt).

## Finding the key {#findkey}

```cpp
--8<-- "tests/algorithm_examples/xor.cpp:findkey"
```

[Try it in Compiler Explorer](ce:xor/findkey){ .md-button .try-it }

The data XORed with their known start give the key.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/xor.html#example-findkey).

## Zeros left as they are {#null}

```cpp
--8<-- "tests/algorithm_examples/xor.cpp:null"
```

[Try it in Compiler Explorer](ce:xor/null){ .md-button .try-it }

The start of a Windows program: its zeros don't show the key.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/xor.html#example-null).

## Output differential {#differential}

```cpp
--8<-- "tests/algorithm_examples/xor.cpp:differential"
```

[Try it in Compiler Explorer](ce:xor/differential){ .md-button .try-it }

After the first 3 bytes the key is the result itself, 3 places before.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/xor.html#example-differential).
