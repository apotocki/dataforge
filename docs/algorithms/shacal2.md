# SHACAL-2

`dataforge/ciphers/shacal2.hpp`: SHACAL-2, the inner part of SHA-256 used as a block cipher (2001).

`int8 | shacal2(key, mode) / int8` encrypts, `int8 / shacal2(key, mode) | int8` decrypts. The key has 16 to 64 bytes,
a multiple of 4; a shorter one is filled with zeros to 64.

The block has 32 bytes: the modes are the classic ones of `dataforge/ciphers/modes.hpp` (ECB, CBC, CFB, OFB, CTR and
their kin, with an IV of 32 bytes). For new data take [AES](aes.md).


```cpp
--8<-- "tests/algorithm_examples/shacal2.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/shacal2.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [SHACAL-2 reference](https://apps.otok-dev.com/hex/algorithms/en/shacal2.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## A sentence encrypted {#encrypt}

```cpp
--8<-- "tests/algorithm_examples/shacal2.cpp:encrypt"
```

[Try it in Compiler Explorer](ce:shacal2/encrypt){ .md-button .try-it }

The key and the IV are referred to, not copied: they must outlive the quark.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/shacal2.html#example-encrypt).

## And back {#decrypt}

```cpp
--8<-- "tests/algorithm_examples/shacal2.cpp:decrypt"
```

[Try it in Compiler Explorer](ce:shacal2/decrypt){ .md-button .try-it }

The same quark with the slash on its other side; a wrong padding throws.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/shacal2.html#example-decrypt).

## One block, the example of NESSIE {#block}

```cpp
--8<-- "tests/algorithm_examples/shacal2.cpp:block"
```

[Try it in Compiler Explorer](ce:shacal2/block){ .md-button .try-it }

The first vector of NESSIE; its key has 64 bytes, all the others are zeros. `ecb()` fills the last block with zeros, a whole one stays as it is.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/shacal2.html#example-block).
