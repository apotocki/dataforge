# AEGIS

`dataforge/ciphers/aegis.hpp`: the AEGIS family (RFC 10032) of Hongjun Wu and Bart Preneel, authenticated encryption
made of the rounds of AES.

`int8 | aegis128l(key, nonce, aad, tag_size) / int8` encrypts and adds the tag, `int8 / aegis128l(...) | int8` checks
it and decrypts. The key and the nonce have 16 bytes each, with `aegis256` 32 each; the tag has 32 bytes, or 16.
`aegis128x2`, `aegis128x4`, `aegis256x2` and `aegis256x4` run several states side by side and give other results.

The tag alone, without encryption, is on the page [AEGISMAC](aegismac.md). A nonce must never be used twice with one
key.


```cpp
--8<-- "tests/algorithm_examples/aegis.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/aegis.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [AEGIS reference](https://apps.otok-dev.com/hex/algorithms/en/aegis.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## A sentence encrypted {#encrypt}

```cpp
--8<-- "tests/algorithm_examples/aegis.cpp:encrypt"
```

[Try it in Compiler Explorer](ce:aegis/encrypt){ .md-button .try-it }

The last 32 bytes are the tag. libsodium calls it `crypto_aead_aegis128l_encrypt`.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/aegis.html#example-encrypt).

## And back {#decrypt}

```cpp
--8<-- "tests/algorithm_examples/aegis.cpp:decrypt"
```

[Try it in Compiler Explorer](ce:aegis/decrypt){ .md-button .try-it }

The tag is checked when the iterator is finished: a wrong key, nonce or associated data, or a changed byte, throws. Bytes that came out before that must not be used.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/aegis.html#example-decrypt).

## The example of RFC 10032 {#known}

```cpp
--8<-- "tests/algorithm_examples/aegis.cpp:known"
```

[Try it in Compiler Explorer](ce:aegis/known){ .md-button .try-it }

The first example for AEGIS-128L: 16 bytes of data and 32 of the tag.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/aegis.html#example-known).

## AEGIS-256 with associated data {#aead}

```cpp
--8<-- "tests/algorithm_examples/aegis.cpp:aead"
```

[Try it in Compiler Explorer](ce:aegis/aead){ .md-button .try-it }

The associated data isn't encrypted, but a change of it is noticed too.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/aegis.html#example-aead).
