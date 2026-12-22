# NOEKEON

`dataforge/ciphers/noekeon.hpp`: Noekeon, a very small block cipher of the project NESSIE (2000).

`int8 | noekeon(key, mode) / int8` encrypts, `int8 / noekeon(key, mode) | int8` decrypts. The key has 16 bytes and is
used in the indirect mode (encrypted with the cipher first), as in Botan.

The block has 16 bytes: the modes are those of [AES](aes.md) but GCM-SIV, GCM and XTS among them. For new data take
[AES](aes.md).


```cpp
--8<-- "tests/algorithm_examples/noekeon.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/noekeon.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [NOEKEON reference](https://apps.otok-dev.com/hex/algorithms/en/noekeon.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## A sentence encrypted {#encrypt}

```cpp
--8<-- "tests/algorithm_examples/noekeon.cpp:encrypt"
```

[Try it in Compiler Explorer](ce:noekeon/encrypt){ .md-button .try-it }

The key and the IV are referred to, not copied: they must outlive the quark.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/noekeon.html#example-encrypt).

## And back {#decrypt}

```cpp
--8<-- "tests/algorithm_examples/noekeon.cpp:decrypt"
```

[Try it in Compiler Explorer](ce:noekeon/decrypt){ .md-button .try-it }

The same quark with the slash on its other side; a wrong padding throws.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/noekeon.html#example-decrypt).

## One block, the indirect key {#block}

```cpp
--8<-- "tests/algorithm_examples/noekeon.cpp:block"
```

[Try it in Compiler Explorer](ce:noekeon/block){ .md-button .try-it }

The direct key would give `B1 65 68 51` at the start. `ecb()` fills the last block with zeros, a whole one stays as it is.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/noekeon.html#example-block).
