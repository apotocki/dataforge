# Kalyna

`dataforge/ciphers/kalyna.hpp`: Kalyna (DSTU 7624:2014), the block cipher of Ukraine.

`int8 | kalyna(block_bits, key, mode) / int8` encrypts, `int8 / kalyna(...) | int8` decrypts. The block has 128, 256
or 512 bits, the key as many or twice as many, at most 512. With a block of 128 bits every mode of the 128-bit ciphers
works, with a larger one the block modes `ecb` to `ctr`.

The hash of the same make is [Kupyna](kupyna.md). For new data take [AES](aes.md) in a mode with a tag.


```cpp
--8<-- "tests/algorithm_examples/kalyna.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/kalyna.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [Kalyna reference](https://apps.otok-dev.com/hex/algorithms/en/kalyna.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## A sentence encrypted {#encrypt}

```cpp
--8<-- "tests/algorithm_examples/kalyna.cpp:encrypt"
```

[Try it in Compiler Explorer](ce:kalyna/encrypt){ .md-button .try-it }

CBC with PKCS padding; Crypto++ has the cipher too.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/kalyna.html#example-encrypt).

## And back {#decrypt}

```cpp
--8<-- "tests/algorithm_examples/kalyna.cpp:decrypt"
```

[Try it in Compiler Explorer](ce:kalyna/decrypt){ .md-button .try-it }

The same quark with the slash on its other side. A wrong key mostly throws, as the padding isn't right.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/kalyna.html#example-decrypt).

## One block, a published example {#block}

```cpp
--8<-- "tests/algorithm_examples/kalyna.cpp:block"
```

[Try it in Compiler Explorer](ce:kalyna/block){ .md-button .try-it }

An example of the authors.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/kalyna.html#example-block).

## Blocks of 512 bits {#wide}

```cpp
--8<-- "tests/algorithm_examples/kalyna.cpp:wide"
```

[Try it in Compiler Explorer](ce:kalyna/wide){ .md-button .try-it }

43 bytes and 21 of padding make one block of 64 bytes.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/kalyna.html#example-wide).
