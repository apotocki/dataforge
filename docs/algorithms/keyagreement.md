# Key agreement

The same secret computed by two sides, each from its own private key and the other's public one: `x25519(priv, pub)`,
`x448(priv, pub)` (`curve448.hpp`), `ecdh(curve, priv, pub)` and `gost_vko(...)` (`gost3410.hpp`); Diffie-Hellman is in
`dh.hpp` and needs C++23 and the library numetron. The result is the raw secret: derive a key from it, for example with
[HKDF](hkdf.md).

`sm2_key_exchange` and `sm9_key_exchange` are protocols: each side also makes an ephemeral key, and `compute` gives the key
and the confirmations. For types known only at run time take `agree` of `pubkey/any_pubkey.hpp`.

```cpp
--8<-- "tests/algorithm_examples/keyagreement.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/keyagreement.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [Key agreement reference](https://apps.otok-dev.com/hex/algorithms/en/keyagreement.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## X25519: Alice and Bob {#x25519}

```cpp
--8<-- "tests/algorithm_examples/keyagreement.cpp:x25519"
```

[Try it in Compiler Explorer](ce:keyagreement/x25519){ .md-button .try-it }

The example of RFC 7748.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/keyagreement.html#example-x25519).

## ECDH with P-256 {#ecdh}

```cpp
--8<-- "tests/algorithm_examples/keyagreement.cpp:ecdh"
```

[Try it in Compiler Explorer](ce:keyagreement/ecdh){ .md-button .try-it }

The example of RFC 5903: the x-coordinate of the common point.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/keyagreement.html#example-ecdh).

## The SM2 key exchange {#sm2}

```cpp
--8<-- "tests/algorithm_examples/keyagreement.cpp:sm2"
```

[Try it in Compiler Explorer](ce:keyagreement/sm2){ .md-button .try-it }

Without a given ephemeral key the object makes a random one; `exchange.ephemeral_key()` is what the other side needs.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/keyagreement.html#example-sm2).
