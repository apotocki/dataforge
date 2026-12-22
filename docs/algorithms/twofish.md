# Twofish

`dataforge/ciphers/twofish.hpp`: Twofish, the block cipher of Bruce Schneier and others, a finalist of the AES competition.

`int8 | twofish(key, mode) / int8` encrypts, `int8 / twofish(key, mode) | int8` decrypts. The key has 1 to 32 bytes:
one shorter than 16, 24 or 32 is filled with zeros to the next of them. The block has 16 bytes; the modes are those of
[AES](aes.md) but `gcm_siv`, in `dataforge/ciphers/modes.hpp`.


```cpp
--8<-- "tests/algorithm_examples/twofish.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/twofish.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [Twofish reference](https://apps.otok-dev.com/hex/algorithms/en/twofish.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## A sentence encrypted {#encrypt}

```cpp
--8<-- "tests/algorithm_examples/twofish.cpp:encrypt"
```

[Try it in Compiler Explorer](ce:twofish/encrypt){ .md-button .try-it }

The key and the IV are referred to, not copied: they must outlive the quark.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/twofish.html#example-encrypt).

## And back {#decrypt}

```cpp
--8<-- "tests/algorithm_examples/twofish.cpp:decrypt"
```

[Try it in Compiler Explorer](ce:twofish/decrypt){ .md-button .try-it }

The same quark with the slash on its other side; a wrong padding throws.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/twofish.html#example-decrypt).

## One block, a published example {#block}

```cpp
--8<-- "tests/algorithm_examples/twofish.cpp:block"
```

[Try it in Compiler Explorer](ce:twofish/block){ .md-button .try-it }

The Twofish paper. `ecb()` fills the last block with zeros, a whole one stays as it is.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/twofish.html#example-block).
