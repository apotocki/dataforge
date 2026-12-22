# Key encapsulation (KEM)

A new secret for the owner of a key: `ml_kem_encapsulate(ml_kem_768, pub)` gives the secret and its ciphertext,
`ml_kem_decapsulate(ml_kem_768, priv, ciphertext)` the same secret. ML-KEM (FIPS 203) is meant to withstand quantum computers;
`xwing.hpp`, `composite.hpp` and `hybrid_kem.hpp` join it with X25519 and other older algorithms. RSA-KEM is in `rsa.hpp` and
needs C++23 and the library numetron, the key encapsulation of SM9 is in `sm9.hpp`.

When the type is known only at run time, from a key file, take `encapsulate` and `decapsulate` of `pubkey/any_pubkey.hpp`.

```cpp
--8<-- "tests/algorithm_examples/kem.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/kem.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [Key encapsulation (KEM) reference](https://apps.otok-dev.com/hex/algorithms/en/kem.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## A secret sent with ML-KEM-512 {#mlkem}

```cpp
--8<-- "tests/algorithm_examples/kem.cpp:mlkem"
```

[Try it in Compiler Explorer](ce:kem/mlkem){ .md-button .try-it }

OpenSSL 3.5 made the ciphertext; the key is the example of RFC 9935. A damaged ciphertext gives another secret, not an error.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/kem.html#example-mlkem).
