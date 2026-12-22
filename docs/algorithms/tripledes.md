# 3DES

`dataforge/ciphers/des.hpp`: 3DES, or Triple DES (NIST SP 800-67).

`int8 | des(3, key, mode) / int8` encrypts, `int8 / des(3, key, mode) | int8` decrypts. The first argument is the
number of keys: 3 with a key of 24 bytes, or 2 with a key of 16, whose first half is then used again as the third key.
A last argument `false` after the mode makes encrypt-encrypt-encrypt of the usual encrypt-decrypt-encrypt.

The block has 8 bytes: the modes are the classic ones of `dataforge/ciphers/modes.hpp` (ECB, CBC, CFB, OFB, CTR and
their kin, with an IV of 8 bytes) and EAX. For new data take [AES](aes.md).


```cpp
--8<-- "tests/algorithm_examples/tripledes.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/tripledes.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [3DES reference](https://apps.otok-dev.com/hex/algorithms/en/tripledes.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## A sentence encrypted {#encrypt}

```cpp
--8<-- "tests/algorithm_examples/tripledes.cpp:encrypt"
```

[Try it in Compiler Explorer](ce:tripledes/encrypt){ .md-button .try-it }

The key and the IV are referred to, not copied: they must outlive the quark.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/tripledes.html#example-encrypt).

## And back {#decrypt}

```cpp
--8<-- "tests/algorithm_examples/tripledes.cpp:decrypt"
```

[Try it in Compiler Explorer](ce:tripledes/decrypt){ .md-button .try-it }

The same quark with the slash on its other side; a wrong padding throws.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/tripledes.html#example-decrypt).

## Three blocks, the example of the standard {#block}

```cpp
--8<-- "tests/algorithm_examples/tripledes.cpp:block"
```

[Try it in Compiler Explorer](ce:tripledes/block){ .md-button .try-it }

The example of NIST SP 800-67. `ecb()` fills the last block with zeros, a whole one stays as it is.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/tripledes.html#example-block).
