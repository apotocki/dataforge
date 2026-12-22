# SAFER

`dataforge/ciphers/safer.hpp`: SAFER K and SAFER SK, the block ciphers of James Massey (1993, 1995).

`int8 | safer_sk(key, mode) / int8` encrypts, `int8 / safer_sk(key, mode) | int8` decrypts. `safer_k(key, mode)` is
the first version, `safer_sk(key, mode)` the one with the corrected key schedule. The key has 8 or 16 bytes. An
argument after the mode is the number of rounds, 1 to 13; without it, 6 for K-64, 8 for SK-64 and 10 for the keys of
16 bytes.

The block has 8 bytes: the modes are the classic ones of `dataforge/ciphers/modes.hpp` (ECB, CBC, CFB, OFB, CTR and
their kin, with an IV of 8 bytes) and EAX. For new data take [AES](aes.md).


```cpp
--8<-- "tests/algorithm_examples/safer.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/safer.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [SAFER reference](https://apps.otok-dev.com/hex/algorithms/en/safer.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## A sentence encrypted {#encrypt}

```cpp
--8<-- "tests/algorithm_examples/safer.cpp:encrypt"
```

[Try it in Compiler Explorer](ce:safer/encrypt){ .md-button .try-it }

The key and the IV are referred to, not copied: they must outlive the quark.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/safer.html#example-encrypt).

## And back {#decrypt}

```cpp
--8<-- "tests/algorithm_examples/safer.cpp:decrypt"
```

[Try it in Compiler Explorer](ce:safer/decrypt){ .md-button .try-it }

The same quark with the slash on its other side; a wrong padding throws.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/safer.html#example-decrypt).

## One block, a published example {#block}

```cpp
--8<-- "tests/algorithm_examples/safer.cpp:block"
```

[Try it in Compiler Explorer](ce:safer/block){ .md-button .try-it }

A known vector of SAFER SK-128 with 10 rounds. `ecb()` fills the last block with zeros, a whole one stays as it is.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/safer.html#example-block).
