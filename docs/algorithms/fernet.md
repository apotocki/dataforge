# Fernet

`dataforge/ciphers/fernet.hpp`: Fernet, the encrypted text tokens of Python's library cryptography: AES-128-CBC,
HMAC-SHA-256 and the time in url-safe Base64.

`fernet_encrypt(key, data, iv, timestamp)` gives the token; without an IV of one's own it takes a random source,
`pubkey_random{}`. `fernet_decrypt(key, token)` checks the tag and gives the data and the time; with `now` and `ttl`
it also refuses a token that is too old. The key has 32 bytes, `fernet_key_decode` reads its usual text of 44
characters.

Every failure throws the same "invalid token", without saying which check failed.


```cpp
--8<-- "tests/algorithm_examples/fernet.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/fernet.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [Fernet reference](https://apps.otok-dev.com/hex/algorithms/en/fernet.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## A sentence encrypted {#encrypt}

```cpp
--8<-- "tests/algorithm_examples/fernet.cpp:encrypt"
```

[Try it in Compiler Explorer](ce:fernet/encrypt){ .md-button .try-it }

The time is the start of 2026. An IV of one's own is for tests only.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/fernet.html#example-encrypt).

## And back {#decrypt}

```cpp
--8<-- "tests/algorithm_examples/fernet.cpp:decrypt"
```

[Try it in Compiler Explorer](ce:fernet/decrypt){ .md-button .try-it }

A wrong key or a changed character throws.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/fernet.html#example-decrypt).

## The example of the specification {#known}

```cpp
--8<-- "tests/algorithm_examples/fernet.cpp:known"
```

[Try it in Compiler Explorer](ce:fernet/known){ .md-button .try-it }

The token of the file `generate.json`.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/fernet.html#example-known).
