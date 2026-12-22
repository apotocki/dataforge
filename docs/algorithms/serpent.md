# Serpent

`dataforge/ciphers/serpent.hpp`: Serpent, the block cipher of Anderson, Biham and Knudsen, second in the AES competition.

`int8 | serpent(key, mode) / int8` encrypts, `int8 / serpent(key, mode) | int8` decrypts. The key has up to 32 bytes:
a shorter one is filled with the byte 01 and zeros, as Serpent's authors say. The bytes are in the order of NESSIE,
Botan, Crypto++, libgcrypt and Linux, not the reverse one of the tables submitted to AES. The block has 16 bytes; the
modes are those of [AES](aes.md) but `gcm_siv`, in `dataforge/ciphers/modes.hpp`.


```cpp
--8<-- "tests/algorithm_examples/serpent.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/serpent.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [Serpent reference](https://apps.otok-dev.com/hex/algorithms/en/serpent.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## A sentence encrypted {#encrypt}

```cpp
--8<-- "tests/algorithm_examples/serpent.cpp:encrypt"
```

[Try it in Compiler Explorer](ce:serpent/encrypt){ .md-button .try-it }

The key and the IV are referred to, not copied: they must outlive the quark.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/serpent.html#example-encrypt).

## And back {#decrypt}

```cpp
--8<-- "tests/algorithm_examples/serpent.cpp:decrypt"
```

[Try it in Compiler Explorer](ce:serpent/decrypt){ .md-button .try-it }

The same quark with the slash on its other side; a wrong padding throws.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/serpent.html#example-decrypt).

## One block, a published example {#block}

```cpp
--8<-- "tests/algorithm_examples/serpent.cpp:block"
```

[Try it in Compiler Explorer](ce:serpent/block){ .md-button .try-it }

NESSIE, set 1, vector 0. `ecb()` fills the last block with zeros, a whole one stays as it is.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/serpent.html#example-block).
