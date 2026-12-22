# Magma and GOST 28147-89

`dataforge/ciphers/magma.hpp`: Magma (GOST R 34.12-2015, now GOST 34.12-2018; RFC 8891), a block of 8 bytes and a key
of 32, and its old form GOST 28147-89 (RFC 5830).

`int8 | magma(key, mode) / int8` encrypts, `int8 / magma(key, mode) | int8` decrypts. Beside the usual modes of an
8-byte block there are `mgm` with a tag (RFC 9058) and `ctr_acpkm`. The old GOST 28147-89 reads the bytes the other
way round and takes an S-box: `magma_qrk<std::endian::little, ...>` with the usual modes or its own counter mode
`gost89_cnt`, with CryptoPro's key meshing if wanted.

A block of 8 bytes is too small for much data under one key. For new data take [AES](aes.md) in a mode with a tag, or
[Kuznyechik](kuznyechik.md) where GOST is asked for.


```cpp
--8<-- "tests/algorithm_examples/magma.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/magma.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [Magma and GOST 28147-89 reference](https://apps.otok-dev.com/hex/algorithms/en/magma.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## A sentence encrypted {#encrypt}

```cpp
--8<-- "tests/algorithm_examples/magma.cpp:encrypt"
```

[Try it in Compiler Explorer](ce:magma/encrypt){ .md-button .try-it }

CBC with PKCS padding.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/magma.html#example-encrypt).

## And back {#decrypt}

```cpp
--8<-- "tests/algorithm_examples/magma.cpp:decrypt"
```

[Try it in Compiler Explorer](ce:magma/decrypt){ .md-button .try-it }

The same quark with the slash on its other side. A wrong key mostly throws, as the padding isn't right.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/magma.html#example-decrypt).

## One block, a published example {#block}

```cpp
--8<-- "tests/algorithm_examples/magma.cpp:block"
```

[Try it in Compiler Explorer](ce:magma/block){ .md-button .try-it }

The example of the standard and of RFC 8891.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/magma.html#example-block).

## The old GOST 28147-89 {#gost89}

```cpp
--8<-- "tests/algorithm_examples/magma.cpp:gost89"
```

[Try it in Compiler Explorer](ce:magma/gost89){ .md-button .try-it }

This is `gost89-cnt` of gost-engine, with the S-box CryptoPro A.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/magma.html#example-gost89).
