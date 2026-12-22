# PBKDF2

`dataforge/hashes/kdf.hpp`: PBKDF2 of RFC 8018, a key from a password, with HMAC over a hash given by its quark:
`pbkdf2(sha256, salt, iterations, size)`; include the hash's header too. No iterations or a size of 0 throws
`std::invalid_argument`. For something new `argon2` or `scrypt` is better: they need memory too.

The quark takes the password as bytes (`int8`) and gives the key when the iterator is finished; `| base16l` turns it into
hex digits, and without it the bytes themselves come out. The function `pbkdf2(sha256, password, salt, iterations, size)`
returns a `std::vector<unsigned char>`. Both take a progress callback as the last argument: it may cancel a long
derivation.


```cpp
--8<-- "tests/algorithm_examples/pbkdf2.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/pbkdf2.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [PBKDF2 reference](https://apps.otok-dev.com/hex/algorithms/en/pbkdf2.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## A key from a password {#rfc7914}

```cpp
--8<-- "tests/algorithm_examples/pbkdf2.cpp:rfc7914"
```

[Try it in Compiler Explorer](ce:pbkdf2/rfc7914){ .md-button .try-it }

The first PBKDF2 vector of RFC 7914; one iteration is for a test only.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/pbkdf2.html#example-rfc7914): the key opens
there in a new tab.

## The password as a part of a file {#part}

```cpp
--8<-- "tests/algorithm_examples/pbkdf2.cpp:part"
```

[Try it in Compiler Explorer](ce:pbkdf2/part){ .md-button .try-it }

Only the bytes pushed count; the password may come in several pushes.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/pbkdf2.html#example-part): a selection of
the file.

## 80000 iterations {#iterations}

```cpp
--8<-- "tests/algorithm_examples/pbkdf2.cpp:iterations"
```

[Try it in Compiler Explorer](ce:pbkdf2/iterations){ .md-button .try-it }

The second vector of RFC 7914. For passwords of your own OWASP advises 600000 iterations with SHA-256.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/pbkdf2.html#example-iterations).

## The key of a WPA2 network {#wpa2}

```cpp
--8<-- "tests/algorithm_examples/pbkdf2.cpp:wpa2"
```

[Try it in Compiler Explorer](ce:pbkdf2/wpa2){ .md-button .try-it }

HMAC-SHA1, the network's name as the salt, 4096 iterations.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/pbkdf2.html#example-wpa2).

## The seed of a BIP-39 wallet {#bip39}

```cpp
--8<-- "tests/algorithm_examples/pbkdf2.cpp:bip39"
```

[Try it in Compiler Explorer](ce:pbkdf2/bip39){ .md-button .try-it }

HMAC-SHA512, 2048 iterations; the salt is the word `mnemonic` and the passphrase, here `TREZOR`.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/pbkdf2.html#example-bip39).

## The empty input {#empty}

```cpp
--8<-- "tests/algorithm_examples/pbkdf2.cpp:empty"
```

[Try it in Compiler Explorer](ce:pbkdf2/empty){ .md-button .try-it }

The key of an empty password.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/pbkdf2.html#example-empty): the run without
a selection.
