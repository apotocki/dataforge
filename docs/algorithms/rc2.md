# RC2

`dataforge/ciphers/rc2.hpp`: RC2 (RFC 2268), the block cipher of Ron Rivest (1987).

`int8 | rc2(key, mode) / int8` encrypts, `int8 / rc2(key, mode) | int8` decrypts. The key has 1 to 128 bytes; its size
is the effective key length too. `rc2_qrk(key, bits, mode)` takes another effective length, as RFC 2268 allows.

The block has 8 bytes: the modes are the classic ones of `dataforge/ciphers/modes.hpp` (ECB, CBC, CFB, OFB, CTR and
their kin, with an IV of 8 bytes) and EAX. For new data take [AES](aes.md).


```cpp
--8<-- "tests/algorithm_examples/rc2.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/rc2.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [RC2 reference](https://apps.otok-dev.com/hex/algorithms/en/rc2.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## A sentence encrypted {#encrypt}

```cpp
--8<-- "tests/algorithm_examples/rc2.cpp:encrypt"
```

[Try it in Compiler Explorer](ce:rc2/encrypt){ .md-button .try-it }

The key and the IV are referred to, not copied: they must outlive the quark.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/rc2.html#example-encrypt).

## And back {#decrypt}

```cpp
--8<-- "tests/algorithm_examples/rc2.cpp:decrypt"
```

[Try it in Compiler Explorer](ce:rc2/decrypt){ .md-button .try-it }

The same quark with the slash on its other side; a wrong padding throws.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/rc2.html#example-decrypt).

## One block, the example of the standard {#block}

```cpp
--8<-- "tests/algorithm_examples/rc2.cpp:block"
```

[Try it in Compiler Explorer](ce:rc2/block){ .md-button .try-it }

An example of RFC 2268, section 5. `ecb()` fills the last block with zeros, a whole one stays as it is.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/rc2.html#example-block).
