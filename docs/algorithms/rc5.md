# RC5

`dataforge/ciphers/rc5.hpp`: RC5 (RFC 2040), the block cipher of Ron Rivest (1994).

`int8 | rc5<32>(12, key, mode) / int8` encrypts, `int8 / rc5<32>(12, key, mode) | int8` decrypts. The template
argument is the size of a word in bits (16, 32 or 64), the first argument the number of rounds, up to 255. The key has
up to 255 bytes.

The block has two words, 8 bytes with `rc5<32>`: the modes are the classic ones of `dataforge/ciphers/modes.hpp` (ECB,
CBC, CFB, OFB, CTR and their kin, with an IV of a block), EAX but for `rc5<16>`, and GCM for `rc5<64>`. For new data
take [AES](aes.md).


```cpp
--8<-- "tests/algorithm_examples/rc5.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/rc5.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [RC5 reference](https://apps.otok-dev.com/hex/algorithms/en/rc5.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## A sentence encrypted {#encrypt}

```cpp
--8<-- "tests/algorithm_examples/rc5.cpp:encrypt"
```

[Try it in Compiler Explorer](ce:rc5/encrypt){ .md-button .try-it }

The key and the IV are referred to, not copied: they must outlive the quark.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/rc5.html#example-encrypt).

## And back {#decrypt}

```cpp
--8<-- "tests/algorithm_examples/rc5.cpp:decrypt"
```

[Try it in Compiler Explorer](ce:rc5/decrypt){ .md-button .try-it }

The same quark with the slash on its other side; a wrong padding throws.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/rc5.html#example-decrypt).

## One block, a published example {#block}

```cpp
--8<-- "tests/algorithm_examples/rc5.cpp:block"
```

[Try it in Compiler Explorer](ce:rc5/block){ .md-button .try-it }

The first example of Rivest's paper. `ecb()` fills the last block with zeros, a whole one stays as it is.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/rc5.html#example-block).
