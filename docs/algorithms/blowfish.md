# Blowfish

`dataforge/ciphers/blowfish.hpp`: Blowfish, the block cipher of Bruce Schneier (1993).

`int8 | blowfish(false, key, mode) / int8` encrypts, `int8 / blowfish(false, key, mode) | int8` decrypts. The first
argument is the compatibility mode: `false` is the usual Blowfish, `true` is mcrypt's `blowfish-compat`, which reads
the halves of a block little-endian. The key has up to 56 bytes and is repeated until it fills the cipher.

The block has 8 bytes: the modes are the classic ones of `dataforge/ciphers/modes.hpp` (ECB, CBC, CFB, OFB, CTR and
their kin, with an IV of 8 bytes) and EAX. For new data take [AES](aes.md).


```cpp
--8<-- "tests/algorithm_examples/blowfish.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/blowfish.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [Blowfish reference](https://apps.otok-dev.com/hex/algorithms/en/blowfish.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## A sentence encrypted {#encrypt}

```cpp
--8<-- "tests/algorithm_examples/blowfish.cpp:encrypt"
```

[Try it in Compiler Explorer](ce:blowfish/encrypt){ .md-button .try-it }

The key and the IV are referred to, not copied: they must outlive the quark.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/blowfish.html#example-encrypt).

## And back {#decrypt}

```cpp
--8<-- "tests/algorithm_examples/blowfish.cpp:decrypt"
```

[Try it in Compiler Explorer](ce:blowfish/decrypt){ .md-button .try-it }

The same quark with the slash on its other side; a wrong padding throws.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/blowfish.html#example-decrypt).

## One block, a published example {#block}

```cpp
--8<-- "tests/algorithm_examples/blowfish.cpp:block"
```

[Try it in Compiler Explorer](ce:blowfish/block){ .md-button .try-it }

A vector of the list on the home page of Blowfish. `ecb()` fills the last block with zeros, a whole one stays as it is.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/blowfish.html#example-block).
