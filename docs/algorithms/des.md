# DES

`dataforge/ciphers/des.hpp`: DES (FIPS 46-3), the standard cipher of the USA from 1977.

`int8 | des(1, key, mode) / int8` encrypts, `int8 / des(1, key, mode) | int8` decrypts. The first argument is the
number of keys: 1 is DES with a key of 8 bytes, 2 and 3 are [3DES](tripledes.md). The key's 56 bits are found quickly
today: take DES only to read old data.

The block has 8 bytes: the modes are the classic ones of `dataforge/ciphers/modes.hpp` (ECB, CBC, CFB, OFB, CTR and
their kin, with an IV of 8 bytes) and EAX. For new data take [AES](aes.md).


```cpp
--8<-- "tests/algorithm_examples/des.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/des.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [DES reference](https://apps.otok-dev.com/hex/algorithms/en/des.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## A sentence encrypted {#encrypt}

```cpp
--8<-- "tests/algorithm_examples/des.cpp:encrypt"
```

[Try it in Compiler Explorer](ce:des/encrypt){ .md-button .try-it }

The key and the IV are referred to, not copied: they must outlive the quark.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/des.html#example-encrypt).

## And back {#decrypt}

```cpp
--8<-- "tests/algorithm_examples/des.cpp:decrypt"
```

[Try it in Compiler Explorer](ce:des/decrypt){ .md-button .try-it }

The same quark with the slash on its other side; a wrong padding throws.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/des.html#example-decrypt).

## One block, the example of the standard {#block}

```cpp
--8<-- "tests/algorithm_examples/des.cpp:block"
```

[Try it in Compiler Explorer](ce:des/block){ .md-button .try-it }

The first block of the example in FIPS 81. `ecb()` fills the last block with zeros, a whole one stays as it is.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/des.html#example-block).
