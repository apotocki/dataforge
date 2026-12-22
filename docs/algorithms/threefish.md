# THREEFISH

`dataforge/ciphers/threefish.hpp`: Threefish, the block cipher inside the hash [Skein](skein.md) (2008).

`int8 | threefish512(key, mode) / int8` encrypts, `int8 / threefish512(key, mode) | int8` decrypts. `threefish256`,
`threefish512` and `threefish1024` have a block and a key of 32, 64 and 128 bytes. `threefish512(key, tweak, mode)`
takes a tweak of 16 bytes, a second input that needn't be secret; without it the tweak is zeros.

The modes are the classic ones of `dataforge/ciphers/modes.hpp` (ECB, CBC, CFB, OFB, CTR and their kin, with an IV of
a block). For new data take [AES](aes.md).


```cpp
--8<-- "tests/algorithm_examples/threefish.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/threefish.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [THREEFISH reference](https://apps.otok-dev.com/hex/algorithms/en/threefish.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## A sentence encrypted {#encrypt}

```cpp
--8<-- "tests/algorithm_examples/threefish.cpp:encrypt"
```

[Try it in Compiler Explorer](ce:threefish/encrypt){ .md-button .try-it }

The key and the IV are referred to, not copied: they must outlive the quark.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/threefish.html#example-encrypt).

## And back {#decrypt}

```cpp
--8<-- "tests/algorithm_examples/threefish.cpp:decrypt"
```

[Try it in Compiler Explorer](ce:threefish/decrypt){ .md-button .try-it }

The same quark with the slash on its other side; a wrong padding throws.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/threefish.html#example-decrypt).

## One block, the example of the authors {#block}

```cpp
--8<-- "tests/algorithm_examples/threefish.cpp:block"
```

[Try it in Compiler Explorer](ce:threefish/block){ .md-button .try-it }

The vector of the authors for Threefish-256. `ecb()` fills the last block with zeros, a whole one stays as it is.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/threefish.html#example-block).

## Threefish-256 with a tweak {#tweak}

```cpp
--8<-- "tests/algorithm_examples/threefish.cpp:tweak"
```

[Try it in Compiler Explorer](ce:threefish/tweak){ .md-button .try-it }

Another tweak gives other bytes with the same key and IV.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/threefish.html#example-tweak).
