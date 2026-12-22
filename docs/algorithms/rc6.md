# RC6

`dataforge/ciphers/rc6.hpp`: RC6, a finalist of the AES competition (1998).

`int8 | rc6<32>(20, key, mode) / int8` encrypts, `int8 / rc6<32>(20, key, mode) | int8` decrypts. The template
argument is the size of a word in bits (16, 32 or 64), the first argument the number of rounds, up to 255. The key has
up to 255 bytes.

The block has four words, 16 bytes with `rc6<32>`: the modes are the classic ones of `dataforge/ciphers/modes.hpp`
(ECB, CBC, CFB, OFB, CTR and their kin, with an IV of a block), EAX but for `rc6<64>`, and GCM for `rc6<32>`. For new
data take [AES](aes.md).


```cpp
--8<-- "tests/algorithm_examples/rc6.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/rc6.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [RC6 reference](https://apps.otok-dev.com/hex/algorithms/en/rc6.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## A sentence encrypted {#encrypt}

```cpp
--8<-- "tests/algorithm_examples/rc6.cpp:encrypt"
```

[Try it in Compiler Explorer](ce:rc6/encrypt){ .md-button .try-it }

The key and the IV are referred to, not copied: they must outlive the quark.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/rc6.html#example-encrypt).

## And back {#decrypt}

```cpp
--8<-- "tests/algorithm_examples/rc6.cpp:decrypt"
```

[Try it in Compiler Explorer](ce:rc6/decrypt){ .md-button .try-it }

The same quark with the slash on its other side; a wrong padding throws.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/rc6.html#example-decrypt).

## One block, a published example {#block}

```cpp
--8<-- "tests/algorithm_examples/rc6.cpp:block"
```

[Try it in Compiler Explorer](ce:rc6/block){ .md-button .try-it }

An example of the paper on RC6. `ecb()` fills the last block with zeros, a whole one stays as it is.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/rc6.html#example-block).
