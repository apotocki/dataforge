# DESX

`dataforge/ciphers/desx.hpp`: DESX, DES with a XOR before and after it.

`int8 | desx(key, mode) / int8` encrypts, `int8 / desx(key, mode) | int8` decrypts. The key has 24 bytes in the order
of OpenSSL's `desx-cbc`: the DES key, the one XORed before DES, the one XORed after it; another size throws
`std::invalid_argument`.

The block has 8 bytes: the modes are the classic ones of `dataforge/ciphers/modes.hpp` (ECB, CBC, CFB, OFB, CTR and
their kin, with an IV of 8 bytes) and EAX. For new data take [AES](aes.md).


```cpp
--8<-- "tests/algorithm_examples/desx.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/desx.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [DESX reference](https://apps.otok-dev.com/hex/algorithms/en/desx.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## A sentence encrypted {#encrypt}

```cpp
--8<-- "tests/algorithm_examples/desx.cpp:encrypt"
```

[Try it in Compiler Explorer](ce:desx/encrypt){ .md-button .try-it }

The key and the IV are referred to, not copied: they must outlive the quark.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/desx.html#example-encrypt).

## And back {#decrypt}

```cpp
--8<-- "tests/algorithm_examples/desx.cpp:decrypt"
```

[Try it in Compiler Explorer](ce:desx/decrypt){ .md-button .try-it }

The same quark with the slash on its other side; a wrong padding throws.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/desx.html#example-decrypt).

## Without the second and the third part it is DES {#block}

```cpp
--8<-- "tests/algorithm_examples/desx.cpp:block"
```

[Try it in Compiler Explorer](ce:desx/block){ .md-button .try-it }

XOR with zeros changes nothing, so this is DES's result. `ecb()` fills the last block with zeros, a whole one stays as it is.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/desx.html#example-block).
