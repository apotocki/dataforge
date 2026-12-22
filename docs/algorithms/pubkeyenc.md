# Public-key encryption

Data encrypted for the owner of a private key. `crypto_box.hpp` has the boxes of NaCl and libsodium: `crypto_box_seal` needs
only the recipient's public key, `crypto_box_easy` is between two known keys. `sm2.hpp` and `sm9.hpp` have the encryption
of the Chinese standards. RSA is in `rsa.hpp` and needs C++23 and the library numetron: `rsa_encrypt(pub, message,
rsa_oaep(sha256))` and `rsa_decrypt(priv, ciphertext, rsa_oaep(sha256))`.

When the type is known only at run time, from a key file, take `public_encrypt` and `private_decrypt` of
`pubkey/any_pubkey.hpp`. The key files are on the page [Key files](keys.md).

```cpp
--8<-- "tests/algorithm_examples/pubkeyenc.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/pubkeyenc.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [Public-key encryption reference](https://apps.otok-dev.com/hex/algorithms/en/pubkeyenc.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## A sealed box opened {#sealed}

```cpp
--8<-- "tests/algorithm_examples/pubkeyenc.cpp:sealed"
```

[Try it in Compiler Explorer](ce:pubkeyenc/sealed){ .md-button .try-it }

`crypto_box_seal(message, public_key)` makes such a box, another one each time; a box that does not verify throws.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/pubkeyenc.html#example-sealed).

## crypto_box from Alice to Bob {#box}

```cpp
--8<-- "tests/algorithm_examples/pubkeyenc.cpp:box"
```

[Try it in Compiler Explorer](ce:pubkeyenc/box){ .md-button .try-it }

libsodium's `crypto_box_easy` gives the same bytes. The nonce must never repeat for a pair of keys.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/pubkeyenc.html#example-box).
