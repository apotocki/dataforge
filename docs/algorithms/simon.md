# SIMON

`dataforge/ciphers/simon.hpp`: Simon, the light block ciphers of the NSA for hardware (2013).

`int8 | simon128(key, mode) / int8` encrypts, `int8 / simon128(key, mode) | int8` decrypts. `simon128` has a block of
128 bits and a key of 16, 24 or 32 bytes, `simon64` a block of 64 bits and a key of 12 or 16; `simon32`, `simon48` and
`simon96` are the smaller and odd sizes of the paper. The bytes go in the order of the authors' code; their paper
prints them reversed.

The block has 16 bytes with `simon128`: the modes are those of [AES](aes.md) but GCM-SIV, GCM and XTS among them. For
new data take [AES](aes.md).


```cpp
--8<-- "tests/algorithm_examples/simon.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/simon.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [SIMON reference](https://apps.otok-dev.com/hex/algorithms/en/simon.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## A sentence encrypted {#encrypt}

```cpp
--8<-- "tests/algorithm_examples/simon.cpp:encrypt"
```

[Try it in Compiler Explorer](ce:simon/encrypt){ .md-button .try-it }

The key and the IV are referred to, not copied: they must outlive the quark.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/simon.html#example-encrypt).

## And back {#decrypt}

```cpp
--8<-- "tests/algorithm_examples/simon.cpp:decrypt"
```

[Try it in Compiler Explorer](ce:simon/decrypt){ .md-button .try-it }

The same quark with the slash on its other side; a wrong padding throws.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/simon.html#example-decrypt).

## One block, the example of the authors {#block}

```cpp
--8<-- "tests/algorithm_examples/simon.cpp:block"
```

[Try it in Compiler Explorer](ce:simon/block){ .md-button .try-it }

The vector of the paper for Simon128/256. `ecb()` fills the last block with zeros, a whole one stays as it is.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/simon.html#example-block).
