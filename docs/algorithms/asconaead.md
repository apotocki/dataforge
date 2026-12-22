# Ascon-AEAD128

`dataforge/ciphers/ascon.hpp`: Ascon-AEAD128 (NIST SP 800-232), the authenticated encryption for small devices.

`int8 | ascon_aead128(key, nonce, aad) / int8` encrypts and adds a tag of 16 bytes, `int8 / ascon_aead128(...) | int8`
checks it and decrypts. The key and the nonce have 16 bytes each. It isn't the older Ascon-128 or Ascon-128a, which
give other bytes.

The hashes of the family are on the page [Ascon](ascon.md). A nonce must never be used twice with one key.


```cpp
--8<-- "tests/algorithm_examples/asconaead.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/asconaead.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [Ascon-AEAD128 reference](https://apps.otok-dev.com/hex/algorithms/en/asconaead.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## A sentence encrypted {#encrypt}

```cpp
--8<-- "tests/algorithm_examples/asconaead.cpp:encrypt"
```

[Try it in Compiler Explorer](ce:asconaead/encrypt){ .md-button .try-it }

The last 16 bytes are the tag.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/asconaead.html#example-encrypt).

## And back {#decrypt}

```cpp
--8<-- "tests/algorithm_examples/asconaead.cpp:decrypt"
```

[Try it in Compiler Explorer](ce:asconaead/decrypt){ .md-button .try-it }

The tag is checked when the iterator is finished: a wrong key, nonce or associated data, or a changed byte, throws. Bytes that came out before that must not be used.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/asconaead.html#example-decrypt).

## A published example {#known}

```cpp
--8<-- "tests/algorithm_examples/asconaead.cpp:known"
```

[Try it in Compiler Explorer](ce:asconaead/known){ .md-button .try-it }

One of the test vectors of the authors.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/asconaead.html#example-known).

## With associated data {#aead}

```cpp
--8<-- "tests/algorithm_examples/asconaead.cpp:aead"
```

[Try it in Compiler Explorer](ce:asconaead/aead){ .md-button .try-it }

The associated data isn't encrypted, but a change of it is noticed too.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/asconaead.html#example-aead).
