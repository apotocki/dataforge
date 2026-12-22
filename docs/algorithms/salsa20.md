# Salsa20

`dataforge/ciphers/salsa20.hpp`: Salsa20, the stream cipher of Daniel J. Bernstein (2005), and XSalsa20.

`int8 | salsa20(key, nonce, counter, rounds) / int8` encrypts, `int8 / salsa20(...) | int8` decrypts; the two do the
same. The key has 32 or 16 bytes, the nonce 8. The counter is 0 by default, the rounds are 20, or 12 and 8 for the
faster versions. `xsalsa20(key, nonce, counter)` takes a key of 32 bytes and a nonce of 24, `xsalsa20_poly1305` is the
secretbox of NaCl and libsodium.

For new data take [AES](aes.md) in a mode with a tag, or [ChaCha20-Poly1305](chacha20.md): a stream cipher alone
doesn't show a changed byte. A key and a nonce must never be used for two messages.


```cpp
--8<-- "tests/algorithm_examples/salsa20.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/salsa20.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [Salsa20 reference](https://apps.otok-dev.com/hex/algorithms/en/salsa20.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## A sentence encrypted {#encrypt}

```cpp
--8<-- "tests/algorithm_examples/salsa20.cpp:encrypt"
```

[Try it in Compiler Explorer](ce:salsa20/encrypt){ .md-button .try-it }

The output is as long as the input. The key and the nonce are referred to, not copied: they must outlive the quark.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/salsa20.html#example-encrypt).

## And back {#decrypt}

```cpp
--8<-- "tests/algorithm_examples/salsa20.cpp:decrypt"
```

[Try it in Compiler Explorer](ce:salsa20/decrypt){ .md-button .try-it }

The same quark with the slash on its other side; a wrong key gives no error.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/salsa20.html#example-decrypt).

## A published example {#known}

```cpp
--8<-- "tests/algorithm_examples/salsa20.cpp:known"
```

[Try it in Compiler Explorer](ce:salsa20/known){ .md-button .try-it }

The first test of eSTREAM. Zeros encrypted are the key stream itself.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/salsa20.html#example-known).

## XSalsa20 {#xsalsa}

```cpp
--8<-- "tests/algorithm_examples/salsa20.cpp:xsalsa"
```

[Try it in Compiler Explorer](ce:salsa20/xsalsa){ .md-button .try-it }

libsodium calls it `crypto_stream_xsalsa20_xor`.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/salsa20.html#example-xsalsa).
