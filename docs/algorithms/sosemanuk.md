# SOSEMANUK

`dataforge/ciphers/sosemanuk.hpp`: SOSEMANUK, the stream cipher of twelve French cryptographers (2005), made of parts
of [Serpent](serpent.md) and SNOW 2.0.

`int8 | sosemanuk(key, iv) / int8` encrypts, `int8 / sosemanuk(key, iv) | int8` decrypts; the two do the same. The key
has 1 to 32 bytes and its size matters, the IV has 16.

For new data take [AES](aes.md) in a mode with a tag, or [ChaCha20-Poly1305](chacha20.md): a stream cipher alone
doesn't show a changed byte. A key and an IV must never be used for two messages.


```cpp
--8<-- "tests/algorithm_examples/sosemanuk.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/sosemanuk.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [SOSEMANUK reference](https://apps.otok-dev.com/hex/algorithms/en/sosemanuk.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## A sentence encrypted {#encrypt}

```cpp
--8<-- "tests/algorithm_examples/sosemanuk.cpp:encrypt"
```

[Try it in Compiler Explorer](ce:sosemanuk/encrypt){ .md-button .try-it }

The output is as long as the input.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/sosemanuk.html#example-encrypt).

## And back {#decrypt}

```cpp
--8<-- "tests/algorithm_examples/sosemanuk.cpp:decrypt"
```

[Try it in Compiler Explorer](ce:sosemanuk/decrypt){ .md-button .try-it }

The same quark with the slash on its other side; a wrong key gives no error.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/sosemanuk.html#example-decrypt).

## A published example {#known}

```cpp
--8<-- "tests/algorithm_examples/sosemanuk.cpp:known"
```

[Try it in Compiler Explorer](ce:sosemanuk/known){ .md-button .try-it }

The first example of the authors. Zeros encrypted are the key stream itself.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/sosemanuk.html#example-known).
