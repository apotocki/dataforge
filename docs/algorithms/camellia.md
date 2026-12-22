# Camellia

`dataforge/ciphers/camellia.hpp`: Camellia (RFC 3713, ISO/IEC 18033-3), the block cipher of NTT and Mitsubishi Electric.

`int8 | camellia(key, mode) / int8` encrypts, `int8 / camellia(key, mode) | int8` decrypts. The key has 16, 24 or 32 bytes, the block 16; the
modes are those of [AES](aes.md) but `gcm_siv`, in `dataforge/ciphers/modes.hpp`.


```cpp
--8<-- "tests/algorithm_examples/camellia.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/camellia.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [Camellia reference](https://apps.otok-dev.com/hex/algorithms/en/camellia.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## A sentence encrypted {#encrypt}

```cpp
--8<-- "tests/algorithm_examples/camellia.cpp:encrypt"
```

[Try it in Compiler Explorer](ce:camellia/encrypt){ .md-button .try-it }

The key and the IV are referred to, not copied: they must outlive the quark.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/camellia.html#example-encrypt).

## And back {#decrypt}

```cpp
--8<-- "tests/algorithm_examples/camellia.cpp:decrypt"
```

[Try it in Compiler Explorer](ce:camellia/decrypt){ .md-button .try-it }

The same quark with the slash on its other side; a wrong padding throws.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/camellia.html#example-decrypt).

## One block, the example of the standard {#block}

```cpp
--8<-- "tests/algorithm_examples/camellia.cpp:block"
```

[Try it in Compiler Explorer](ce:camellia/block){ .md-button .try-it }

RFC 3713, A. `ecb()` fills the last block with zeros, a whole one stays as it is.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/camellia.html#example-block).
