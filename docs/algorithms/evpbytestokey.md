# EVP_BytesToKey

`dataforge/hashes/evp_kdf.hpp`: the key derivation of `openssl enc` without `-pbkdf2`, for files that begin with
`Salted__`. These are functions, not quarks:

- `evp_bytes_to_key(hash, password, salt, count, key_len, iv_len)` gives the `key` and the `iv`; the salt is 8 bytes or
  `{}`, the count is 1 in OpenSSL. The hash is any of dataforge's: include its header too;
- `openssl_salted_split(data)` gives the `salt` and the `payload` of a file, `openssl_salted_join(salt, payload)` puts them
  together.

OpenSSL takes SHA-256 since 1.1.0 and took MD5 before. The hash runs once, so this is for old files: for new ones take
[PBKDF2](pbkdf2.md) or [Argon2](argon2.md). Wrong parameters throw `std::invalid_argument`.


```cpp
--8<-- "tests/algorithm_examples/evpbytestokey.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/evpbytestokey.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [EVP_BytesToKey reference](https://apps.otok-dev.com/hex/algorithms/en/evpbytestokey.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## The key and IV of openssl enc {#openssl}

```cpp
--8<-- "tests/algorithm_examples/evpbytestokey.cpp:openssl"
```

[Try it in Compiler Explorer](ce:evpbytestokey/openssl){ .md-button .try-it }

The same as `openssl enc -aes-256-cbc -md sha256 -S 0102030405060708 -k password -P` prints.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/evpbytestokey.html#example-openssl), where the
result is a text as OpenSSL prints it.

## The password as a part of a file {#part}

```cpp
--8<-- "tests/algorithm_examples/evpbytestokey.cpp:part"
```

[Try it in Compiler Explorer](ce:evpbytestokey/part){ .md-button .try-it }

Only the bytes given count.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/evpbytestokey.html#example-part): a selection of
the file.

## The key of an encrypted file {#file}

```cpp
--8<-- "tests/algorithm_examples/evpbytestokey.cpp:file"
```

[Try it in Compiler Explorer](ce:evpbytestokey/file){ .md-button .try-it }

`openssl_salted_split` takes the salt out of the file, and the derived key decrypts the rest: `aes(128, ...)` is AES, whose
block is 128 bits, and the size of the key makes it AES-256.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/evpbytestokey.html#example-file), which stops at the
key: the same salt and passphrase.

## A file made before OpenSSL 1.1.0 {#md5}

```cpp
--8<-- "tests/algorithm_examples/evpbytestokey.cpp:md5"
```

[Try it in Compiler Explorer](ce:evpbytestokey/md5){ .md-button .try-it }

CryptoJS derives its keys from a passphrase in the same way.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/evpbytestokey.html#example-md5).

## A key for 3DES {#des3}

```cpp
--8<-- "tests/algorithm_examples/evpbytestokey.cpp:des3"
```

[Try it in Compiler Explorer](ce:evpbytestokey/des3){ .md-button .try-it }

The same as `openssl enc -des3 -md md5 -S A1B2C3D4E5F60718 -k test -P` prints.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/evpbytestokey.html#example-des3).

## Without a salt {#nosalt}

```cpp
--8<-- "tests/algorithm_examples/evpbytestokey.cpp:nosalt"
```

[Try it in Compiler Explorer](ce:evpbytestokey/nosalt){ .md-button .try-it }

The key is simply the MD5 of the password.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/evpbytestokey.html#example-nosalt).

## The empty input {#empty}

```cpp
--8<-- "tests/algorithm_examples/evpbytestokey.cpp:empty"
```

[Try it in Compiler Explorer](ce:evpbytestokey/empty){ .md-button .try-it }

The key and IV of an empty password.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/evpbytestokey.html#example-empty): the run without
a selection.
