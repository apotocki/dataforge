# CAST5

`dataforge/ciphers/cast5.hpp`: CAST5, or CAST-128 (RFC 2144), the block cipher of older PGP and GnuPG files.

`int8 | cast5(key, mode) / int8` encrypts, `int8 / cast5(key, mode) | int8` decrypts. The key has 5 to 16 bytes,
another size throws `std::invalid_argument`; up to 10 bytes the cipher takes 12 rounds, above them 16.

The block has 8 bytes: the modes are the classic ones of `dataforge/ciphers/modes.hpp` (ECB, CBC, CFB, OFB, CTR and
their kin, with an IV of 8 bytes) and EAX. For new data take [AES](aes.md).


```cpp
--8<-- "tests/algorithm_examples/cast5.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/cast5.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [CAST5 reference](https://apps.otok-dev.com/hex/algorithms/en/cast5.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## A sentence encrypted {#encrypt}

```cpp
--8<-- "tests/algorithm_examples/cast5.cpp:encrypt"
```

[Try it in Compiler Explorer](ce:cast5/encrypt){ .md-button .try-it }

The key and the IV are referred to, not copied: they must outlive the quark.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/cast5.html#example-encrypt).

## And back {#decrypt}

```cpp
--8<-- "tests/algorithm_examples/cast5.cpp:decrypt"
```

[Try it in Compiler Explorer](ce:cast5/decrypt){ .md-button .try-it }

The same quark with the slash on its other side; a wrong padding throws.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/cast5.html#example-decrypt).

## One block, the example of the standard {#block}

```cpp
--8<-- "tests/algorithm_examples/cast5.cpp:block"
```

[Try it in Compiler Explorer](ce:cast5/block){ .md-button .try-it }

RFC 2144, B.1. `ecb()` fills the last block with zeros, a whole one stays as it is.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/cast5.html#example-block).
