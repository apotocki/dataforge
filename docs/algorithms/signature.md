# Signatures

Signatures are quarks: `int8 | ed25519_sign(key)` and `int8 | ecdsa_sign(ec_p256, key, sha256)` take the message and give
the signature, `ed25519_verify(pub, signature)` and `ecdsa_verify(...)` give nothing and throw when it does not match. The
other types have headers of their own: `curve448.hpp`, `ml_dsa.hpp`, `slh_dsa.hpp`, `composite.hpp`, `gost3410.hpp`,
`sm2.hpp`, `sm9.hpp`, and with C++23 and the library numetron `rsa.hpp` and `dsa.hpp`.

When the type is known only at run time, from a key file, take `make_signer` and `make_verifier` of
`pubkey/any_pubkey.hpp`: they accept every type and the message in pieces of any size. The key files are on the page
[Key files](keys.md).

```cpp
--8<-- "tests/algorithm_examples/signature.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/signature.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [Signatures reference](https://apps.otok-dev.com/hex/algorithms/en/signature.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## A sentence signed with Ed25519 {#sign}

```cpp
--8<-- "tests/algorithm_examples/signature.cpp:sign"
```

[Try it in Compiler Explorer](ce:signature/sign){ .md-button .try-it }

The key is the example of RFC 8410, for trying only.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/signature.html#example-sign).

## The signature checked {#verify}

```cpp
--8<-- "tests/algorithm_examples/signature.cpp:verify"
```

[Try it in Compiler Explorer](ce:signature/verify){ .md-button .try-it }

Another message or another key gives `false`.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/signature.html#example-verify).

## ECDSA with P-256, a published example {#ecdsa}

```cpp
--8<-- "tests/algorithm_examples/signature.cpp:ecdsa"
```

[Try it in Compiler Explorer](ce:signature/ecdsa){ .md-button .try-it }

The example of RFC 6979 with SHA-256, in DER; `ecdsa_signature_format::raw` as the last argument gives r and s side by side.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/signature.html#example-ecdsa).
