# ZUC

`dataforge/ciphers/zuc.hpp`: ZUC-128 (GM/T 0001-2012), China's stream cipher, ZUC-256 (2018) and 128-EEA3, the
encryption of LTE and 5G.

`int8 | zuc(key, iv) / int8` encrypts, `int8 / zuc(key, iv) | int8` decrypts; the two do the same. A key and an IV of
16 bytes make ZUC-128; a key of 32 bytes with an IV of 25, or 23 in the packing of GmSSL, ZUC-256. `eea3(key, count,
bearer, direction)` makes the IV from the numbers of the radio packet; a message has whole bytes. The tags are on the
page of [ZUC MAC](zucmac.md).

For new data take [AES](aes.md) in a mode with a tag, or [ChaCha20-Poly1305](chacha20.md): a stream cipher alone
doesn't show a changed byte. A key and an IV must never be used for two messages.


```cpp
--8<-- "tests/algorithm_examples/zuc.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/zuc.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [ZUC reference](https://apps.otok-dev.com/hex/algorithms/en/zuc.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## A sentence encrypted {#encrypt}

```cpp
--8<-- "tests/algorithm_examples/zuc.cpp:encrypt"
```

[Try it in Compiler Explorer](ce:zuc/encrypt){ .md-button .try-it }

The output is as long as the input. The key and the IV are read when the iterator is made.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/zuc.html#example-encrypt).

## And back {#decrypt}

```cpp
--8<-- "tests/algorithm_examples/zuc.cpp:decrypt"
```

[Try it in Compiler Explorer](ce:zuc/decrypt){ .md-button .try-it }

The same quark with the slash on its other side; a wrong key gives no error.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/zuc.html#example-decrypt).

## A published example {#known}

```cpp
--8<-- "tests/algorithm_examples/zuc.cpp:known"
```

[Try it in Compiler Explorer](ce:zuc/known){ .md-button .try-it }

The first example of the specification. Zeros encrypted are the key stream itself.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/zuc.html#example-known).

## 128-EEA3 {#eea3}

```cpp
--8<-- "tests/algorithm_examples/zuc.cpp:eea3"
```

[Try it in Compiler Explorer](ce:zuc/eea3){ .md-button .try-it }

The key and the numbers are those of 3GPP's second test set.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/zuc.html#example-eea3).
