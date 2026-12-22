# Key files (PEM, DER)

Private and public keys as other programs keep them: PEM text or DER bytes, in PKCS#8, SubjectPublicKeyInfo and the older
containers of RSA and EC keys. `read_private_key` and `read_public_key` take the DER of any key type and tell which one it
is (`key_info::algorithm`); `private_key_to_pem`, `public_key_to_pem` and `ec_private_key_to_pem` write a key of a type
named in the code. `encrypted_key.hpp` encrypts and decrypts PKCS#8 with a password.

With the type known only at run time, and to generate or describe a key, take `pubkey/any_key.hpp`. RSA, DSA and
Diffie-Hellman need C++23 and the library numetron there. The signatures are on the page [Signatures](signature.md).

```cpp
--8<-- "tests/algorithm_examples/keys.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/keys.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [Key files (PEM, DER) reference](https://apps.otok-dev.com/hex/algorithms/en/keys.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## The public key of a private one {#public}

```cpp
--8<-- "tests/algorithm_examples/keys.cpp:public"
```

[Try it in Compiler Explorer](ce:keys/public){ .md-button .try-it }

The keys are the example of RFC 8410, for trying only.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/keys.html#example-public).

## An old EC key as PKCS#8 {#convert}

```cpp
--8<-- "tests/algorithm_examples/keys.cpp:convert"
```

[Try it in Compiler Explorer](ce:keys/convert){ .md-button .try-it }

`ec_private_key_to_pem` writes the first form again.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/keys.html#example-convert).

## An encrypted key opened {#decrypt}

```cpp
--8<-- "tests/algorithm_examples/keys.cpp:decrypt"
```

[Try it in Compiler Explorer](ce:keys/decrypt){ .md-button .try-it }

OpenSSL made it, with PBKDF2 and AES-256-CBC. A wrong password throws; `encrypt_private_key` goes the other way.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/keys.html#example-decrypt).
