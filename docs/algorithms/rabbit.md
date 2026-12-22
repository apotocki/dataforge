# Rabbit

`dataforge/ciphers/rabbit.hpp`: Rabbit (RFC 4503), the stream cipher of Cryptico (2003).

`int8 | rabbit(key, iv) / int8` encrypts, `int8 / rabbit(key, iv) | int8` decrypts; the two do the same. The key has
16 bytes, the IV 8. `rabbit(key)` works without an IV, which isn't the same as an IV of zeros. The bytes go in the
order of eSTREAM and Crypto++; RFC 4503 prints the key, the IV and every 16 bytes of the stream reversed.

For new data take [AES](aes.md) in a mode with a tag, or [ChaCha20-Poly1305](chacha20.md): a stream cipher alone
doesn't show a changed byte. A key and an IV must never be used for two messages.


```cpp
--8<-- "tests/algorithm_examples/rabbit.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/rabbit.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [Rabbit reference](https://apps.otok-dev.com/hex/algorithms/en/rabbit.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## A sentence encrypted {#encrypt}

```cpp
--8<-- "tests/algorithm_examples/rabbit.cpp:encrypt"
```

[Try it in Compiler Explorer](ce:rabbit/encrypt){ .md-button .try-it }

The output is as long as the input.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/rabbit.html#example-encrypt).

## And back {#decrypt}

```cpp
--8<-- "tests/algorithm_examples/rabbit.cpp:decrypt"
```

[Try it in Compiler Explorer](ce:rabbit/decrypt){ .md-button .try-it }

The same quark with the slash on its other side; a wrong key gives no error.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/rabbit.html#example-decrypt).

## The example of RFC 4503 {#known}

```cpp
--8<-- "tests/algorithm_examples/rabbit.cpp:known"
```

[Try it in Compiler Explorer](ce:rabbit/known){ .md-button .try-it }

Section A.1, without an IV; the RFC prints these bytes from the last to the first.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/rabbit.html#example-known).
