# ChaCha20

`dataforge/ciphers/chacha.hpp`: ChaCha20 and ChaCha20-Poly1305 (RFC 8439), the stream cipher of Daniel J. Bernstein,
with XChaCha20 and XChaCha20-Poly1305.

`int8 | chacha20(key, nonce, counter) / int8` encrypts, `int8 / chacha20(key, nonce, counter) | int8` decrypts; the
two do the same. The key has 32 bytes, the nonce 12, or 8 for the original cipher of 2008 with its longer counter;
`xchacha20` takes a nonce of 24. The counter is the number of the first block of 64 bytes, 0 by default.

`chacha20_poly1305(key, nonce, aad)` and `xchacha20_poly1305` add a tag of 16 bytes, and decryption checks it when the
iterator is finished: take these for new data. A nonce must never be used twice with one key.


```cpp
--8<-- "tests/algorithm_examples/chacha20.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/chacha20.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [ChaCha20 reference](https://apps.otok-dev.com/hex/algorithms/en/chacha20.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## A sentence encrypted {#encrypt}

```cpp
--8<-- "tests/algorithm_examples/chacha20.cpp:encrypt"
```

[Try it in Compiler Explorer](ce:chacha20/encrypt){ .md-button .try-it }

The output is as long as the input. The key and the nonce are referred to, not copied: they must outlive the quark.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/chacha20.html#example-encrypt).

## And back {#decrypt}

```cpp
--8<-- "tests/algorithm_examples/chacha20.cpp:decrypt"
```

[Try it in Compiler Explorer](ce:chacha20/decrypt){ .md-button .try-it }

The same quark with the slash on its other side; a wrong key gives no error.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/chacha20.html#example-decrypt).

## The example of RFC 8439 {#known}

```cpp
--8<-- "tests/algorithm_examples/chacha20.cpp:known"
```

[Try it in Compiler Explorer](ce:chacha20/known){ .md-button .try-it }

Section 2.4.2; its stream starts with block 1.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/chacha20.html#example-known).

## ChaCha20-Poly1305 with associated data {#aead}

```cpp
--8<-- "tests/algorithm_examples/chacha20.cpp:aead"
```

[Try it in Compiler Explorer](ce:chacha20/aead){ .md-button .try-it }

The last 16 bytes are the tag. The associated data isn't encrypted, but a change of it is noticed too.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/chacha20.html#example-aead).

## XChaCha20-Poly1305 {#xaead}

```cpp
--8<-- "tests/algorithm_examples/chacha20.cpp:xaead"
```

[Try it in Compiler Explorer](ce:chacha20/xaead){ .md-button .try-it }

The nonce of 24 bytes is long enough to be random; libsodium has it too.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/chacha20.html#example-xaead).
