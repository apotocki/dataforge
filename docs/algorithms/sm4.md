# SM4

`dataforge/ciphers/sm4.hpp`: SM4 (GB/T 32907-2016), China's standard block cipher.

`int8 | sm4(key, mode) / int8` encrypts, `int8 / sm4(key, mode) | int8` decrypts. The key has 16 bytes, the block 16; the
modes are those of [AES](aes.md) but `gcm_siv`, in `dataforge/ciphers/modes.hpp`.


```cpp
--8<-- "tests/algorithm_examples/sm4.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/sm4.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [SM4 reference](https://apps.otok-dev.com/hex/algorithms/en/sm4.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## A sentence encrypted {#encrypt}

```cpp
--8<-- "tests/algorithm_examples/sm4.cpp:encrypt"
```

[Try it in Compiler Explorer](ce:sm4/encrypt){ .md-button .try-it }

The key and the IV are referred to, not copied: they must outlive the quark.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/sm4.html#example-encrypt).

## And back {#decrypt}

```cpp
--8<-- "tests/algorithm_examples/sm4.cpp:decrypt"
```

[Try it in Compiler Explorer](ce:sm4/decrypt){ .md-button .try-it }

The same quark with the slash on its other side; a wrong padding throws.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/sm4.html#example-decrypt).

## One block, the example of the standard {#block}

```cpp
--8<-- "tests/algorithm_examples/sm4.cpp:block"
```

[Try it in Compiler Explorer](ce:sm4/block){ .md-button .try-it }

GB/T 32907-2016, A.1. `ecb()` fills the last block with zeros, a whole one stays as it is.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/sm4.html#example-block).

## GCM with associated data {#gcm}

```cpp
--8<-- "tests/algorithm_examples/sm4.cpp:gcm"
```

[Try it in Compiler Explorer](ce:sm4/gcm){ .md-button .try-it }

The tag of 16 bytes comes after the data. Decryption checks it in `finish()`, which throws: use nothing before that.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/sm4.html#example-gcm).
