# TEA and XTEA

`dataforge/ciphers/tea.hpp`: TEA (1994) and XTEA (1997), the tiny block ciphers of David Wheeler and Roger Needham.

`int8 | tea(key, mode) / int8` encrypts, `int8 / tea(key, mode) | int8` decrypts. The key has 16 bytes. An argument
after the mode is the number of cycles, 32 by default; a cycle is two rounds. The words are big-endian, as in Crypto++
and Botan. `xtea` is called the same way.

The block has 8 bytes: the modes are the classic ones of `dataforge/ciphers/modes.hpp` (ECB, CBC, CFB, OFB, CTR and
their kin, with an IV of 8 bytes) and EAX. For new data take [AES](aes.md).


```cpp
--8<-- "tests/algorithm_examples/tea.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/tea.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [TEA and XTEA reference](https://apps.otok-dev.com/hex/algorithms/en/tea.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## A sentence encrypted {#encrypt}

```cpp
--8<-- "tests/algorithm_examples/tea.cpp:encrypt"
```

[Try it in Compiler Explorer](ce:tea/encrypt){ .md-button .try-it }

The key and the IV are referred to, not copied: they must outlive the quark.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/tea.html#example-encrypt).

## And back {#decrypt}

```cpp
--8<-- "tests/algorithm_examples/tea.cpp:decrypt"
```

[Try it in Compiler Explorer](ce:tea/decrypt){ .md-button .try-it }

The same quark with the slash on its other side; a wrong padding throws.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/tea.html#example-decrypt).

## One block, a published example {#block}

```cpp
--8<-- "tests/algorithm_examples/tea.cpp:block"
```

[Try it in Compiler Explorer](ce:tea/block){ .md-button .try-it }

An example of the authors of TEA. `ecb()` fills the last block with zeros, a whole one stays as it is.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/tea.html#example-block).

## The same with XTEA {#xtea}

```cpp
--8<-- "tests/algorithm_examples/tea.cpp:xtea"
```

[Try it in Compiler Explorer](ce:tea/xtea){ .md-button .try-it }

Another cipher, not a mode of TEA: all the bytes differ.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/tea.html#example-xtea).
