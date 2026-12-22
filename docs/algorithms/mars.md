# MARS

`dataforge/ciphers/mars.hpp`: MARS, IBM's finalist of the AES competition (1998).

`int8 | mars(key, mode) / int8` encrypts, `int8 / mars(key, mode) | int8` decrypts. The key has 16 to 56 bytes, a
multiple of 4. The key schedule is the corrected one of 1999.

The block has 16 bytes: the modes are those of [AES](aes.md) but GCM-SIV, GCM and XTS among them. For new data take
[AES](aes.md).


```cpp
--8<-- "tests/algorithm_examples/mars.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/mars.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [MARS reference](https://apps.otok-dev.com/hex/algorithms/en/mars.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## A sentence encrypted {#encrypt}

```cpp
--8<-- "tests/algorithm_examples/mars.cpp:encrypt"
```

[Try it in Compiler Explorer](ce:mars/encrypt){ .md-button .try-it }

The key and the IV are referred to, not copied: they must outlive the quark.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/mars.html#example-encrypt).

## And back {#decrypt}

```cpp
--8<-- "tests/algorithm_examples/mars.cpp:decrypt"
```

[Try it in Compiler Explorer](ce:mars/decrypt){ .md-button .try-it }

The same quark with the slash on its other side; a wrong padding throws.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/mars.html#example-decrypt).

## One block, a published example {#block}

```cpp
--8<-- "tests/algorithm_examples/mars.cpp:block"
```

[Try it in Compiler Explorer](ce:mars/block){ .md-button .try-it }

A known vector of the corrected MARS. `ecb()` fills the last block with zeros, a whole one stays as it is.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/mars.html#example-block).
