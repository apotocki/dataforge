# HKDF

`dataforge/hashes/kdf.hpp`: HKDF of RFC 5869, keys from a strong secret, with HMAC over a hash given by its quark:
`hkdf(sha256, salt, info, size)`, and its two steps alone, `hkdf_extract(sha256, salt)` and
`hkdf_expand(sha256, info, size)`; include the hash's header too. The size is at most 255 digests, more throws
`std::invalid_argument`. For passwords take `pbkdf2`, `scrypt` or `argon2`.

The quark takes the secret as bytes (`int8`) and gives the key when the iterator is finished; `| base16l` turns it into
hex digits, and without it the bytes themselves come out. The functions `hkdf(sha256, secret, salt, info, size)`,
`hkdf_extract(sha256, secret, salt)` and `hkdf_expand(sha256, prk, info, size)` return a `std::vector<unsigned char>`.


```cpp
--8<-- "tests/algorithm_examples/hkdf.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/hkdf.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [HKDF reference](https://apps.otok-dev.com/hex/algorithms/en/hkdf.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## A key from a secret {#rfc5869}

```cpp
--8<-- "tests/algorithm_examples/hkdf.cpp:rfc5869"
```

[Try it in Compiler Explorer](ce:hkdf/rfc5869){ .md-button .try-it }

Test case 1 of RFC 5869.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/hkdf.html#example-rfc5869): the key opens
there in a new tab.

## The secret as a part of a file {#part}

```cpp
--8<-- "tests/algorithm_examples/hkdf.cpp:part"
```

[Try it in Compiler Explorer](ce:hkdf/part){ .md-button .try-it }

Only the bytes pushed count; the secret may come in several pushes.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/hkdf.html#example-part): a selection of
the file.

## Another key from the same secret {#label}

```cpp
--8<-- "tests/algorithm_examples/hkdf.cpp:label"
```

[Try it in Compiler Explorer](ce:hkdf/label){ .md-button .try-it }

The info is a string here: each label gives an independent key.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/hkdf.html#example-label).

## Extract: the pseudorandom key {#extract}

```cpp
--8<-- "tests/algorithm_examples/hkdf.cpp:extract"
```

[Try it in Compiler Explorer](ce:hkdf/extract){ .md-button .try-it }

The first step alone: HMAC of the secret keyed by the salt, `hmac(sha256, salt)`.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/hkdf.html#example-extract).

## Expand: keys from the PRK {#expand}

```cpp
--8<-- "tests/algorithm_examples/hkdf.cpp:expand"
```

[Try it in Compiler Explorer](ce:hkdf/expand){ .md-button .try-it }

The second step alone, over the previous example's PRK: the key of the first example.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/hkdf.html#example-expand).

## Without salt and info {#nosalt}

```cpp
--8<-- "tests/algorithm_examples/hkdf.cpp:nosalt"
```

[Try it in Compiler Explorer](ce:hkdf/nosalt){ .md-button .try-it }

An empty salt is the same as zeros of the hash's size.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/hkdf.html#example-nosalt).

## The empty input {#empty}

```cpp
--8<-- "tests/algorithm_examples/hkdf.cpp:empty"
```

[Try it in Compiler Explorer](ce:hkdf/empty){ .md-button .try-it }

A key from no secret: anyone who knows the salt and the info can compute it.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/hkdf.html#example-empty): the run without
a selection.
