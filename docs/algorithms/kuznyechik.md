# Kuznyechik

`dataforge/ciphers/kuznyechik.hpp`: Kuznyechik (GOST R 34.12-2015, now GOST 34.12-2018; RFC 7801), the block cipher of
Russia with a block of 16 bytes and a key of 32.

`int8 | kuznyechik(key, mode) / int8` encrypts, `int8 / kuznyechik(key, mode) | int8` decrypts. Every mode of the
128-bit ciphers works, and the Russian ones: `mgm` with a tag (RFC 9058), whose nonce has its first bit 0, and
`ctr_acpkm`, which changes the key after every section.

The older cipher of the same standard is [Magma](magma.md). For new data take [AES](aes.md) in a mode with a tag, or
MGM where GOST is asked for.


```cpp
--8<-- "tests/algorithm_examples/kuznyechik.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/kuznyechik.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [Kuznyechik reference](https://apps.otok-dev.com/hex/algorithms/en/kuznyechik.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## A sentence encrypted {#encrypt}

```cpp
--8<-- "tests/algorithm_examples/kuznyechik.cpp:encrypt"
```

[Try it in Compiler Explorer](ce:kuznyechik/encrypt){ .md-button .try-it }

CBC with PKCS padding.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/kuznyechik.html#example-encrypt).

## And back {#decrypt}

```cpp
--8<-- "tests/algorithm_examples/kuznyechik.cpp:decrypt"
```

[Try it in Compiler Explorer](ce:kuznyechik/decrypt){ .md-button .try-it }

The same quark with the slash on its other side. A wrong key mostly throws, as the padding isn't right.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/kuznyechik.html#example-decrypt).

## One block, a published example {#block}

```cpp
--8<-- "tests/algorithm_examples/kuznyechik.cpp:block"
```

[Try it in Compiler Explorer](ce:kuznyechik/block){ .md-button .try-it }

The example of the standard and of RFC 7801.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/kuznyechik.html#example-block).

## MGM with associated data {#mgm}

```cpp
--8<-- "tests/algorithm_examples/kuznyechik.cpp:mgm"
```

[Try it in Compiler Explorer](ce:kuznyechik/mgm){ .md-button .try-it }

The last 16 bytes are the tag.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/kuznyechik.html#example-mgm).
