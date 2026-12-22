# SKIPJACK

`dataforge/ciphers/skipjack.hpp`: SKIPJACK, the block cipher of the NSA's Clipper chip (declassified in 1998).

`int8 | skipjack(key, mode) / int8` encrypts, `int8 / skipjack(key, mode) | int8` decrypts. The key has 10 bytes. The
bytes go in the order of the specification; Crypto++ reverses them.

The block has 8 bytes: the modes are the classic ones of `dataforge/ciphers/modes.hpp` (ECB, CBC, CFB, OFB, CTR and
their kin, with an IV of 8 bytes) and EAX. For new data take [AES](aes.md).


```cpp
--8<-- "tests/algorithm_examples/skipjack.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/skipjack.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [SKIPJACK reference](https://apps.otok-dev.com/hex/algorithms/en/skipjack.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## A sentence encrypted {#encrypt}

```cpp
--8<-- "tests/algorithm_examples/skipjack.cpp:encrypt"
```

[Try it in Compiler Explorer](ce:skipjack/encrypt){ .md-button .try-it }

The key and the IV are referred to, not copied: they must outlive the quark.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/skipjack.html#example-encrypt).

## And back {#decrypt}

```cpp
--8<-- "tests/algorithm_examples/skipjack.cpp:decrypt"
```

[Try it in Compiler Explorer](ce:skipjack/decrypt){ .md-button .try-it }

The same quark with the slash on its other side; a wrong padding throws.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/skipjack.html#example-decrypt).

## One block, the example of the standard {#block}

```cpp
--8<-- "tests/algorithm_examples/skipjack.cpp:block"
```

[Try it in Compiler Explorer](ce:skipjack/block){ .md-button .try-it }

The example of the specification. `ecb()` fills the last block with zeros, a whole one stays as it is.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/skipjack.html#example-block).
