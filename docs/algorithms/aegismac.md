# AEGISMAC

`dataforge/ciphers/aegis.hpp`: the message authentication codes of AEGIS (RFC 10032), built from the round function of
AES: `aegis128l_mac(key, nonce)` with a 16-byte key and nonce, `aegis256_mac(key, nonce)` with 32 bytes each, and the
parallel `aegis128x2_mac`, `aegis128x4_mac`, `aegis256x2_mac`, `aegis256x4_mac`. The tag has 32 bytes, or 16 with a
third argument: `aegis128l_mac(key, nonce, 16)`. A key or a nonce of another size throws `std::invalid_argument`. The
MACs may take several messages under one key and nonce; the AEGIS ciphers must not.

A MAC quark takes bytes (`int8`) and gives the tag when the iterator is finished; `| base16l` turns it into hex digits
in lower case (`base16u`: upper case), and without it the bytes themselves come out.

```cpp
--8<-- "tests/algorithm_examples/aegismac.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/aegismac.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [AEGISMAC reference](https://apps.otok-dev.com/hex/algorithms/en/aegismac.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## AEGISMAC-128L {#rfc10032}

```cpp
--8<-- "tests/algorithm_examples/aegismac.cpp:rfc10032"
```

[Try it in Compiler Explorer](ce:aegismac/rfc10032){ .md-button .try-it }

The test vector A.8.1 of RFC 10032.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/aegismac.html#example-rfc10032): the tag opens
there in a new tab, its 32 bytes `9490E7C8...`.

## The tag of a part of a file {#part}

```cpp
--8<-- "tests/algorithm_examples/aegismac.cpp:part"
```

[Try it in Compiler Explorer](ce:aegismac/part){ .md-button .try-it }

Only the bytes pushed count. An iterator takes any number of pushes before `finish()`: a file can be read and pushed
block by block.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/aegismac.html#example-part): a selection of
the file.

## A 16-byte tag {#tag16}

```cpp
--8<-- "tests/algorithm_examples/aegismac.cpp:tag16"
```

[Try it in Compiler Explorer](ce:aegismac/tag16){ .md-button .try-it }

The same vector's 128-bit tag. The size enters the computation: it is not the start of the 32-byte one.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/aegismac.html#example-tag16).

## AEGISMAC-256 {#aegis256}

```cpp
--8<-- "tests/algorithm_examples/aegismac.cpp:aegis256"
```

[Try it in Compiler Explorer](ce:aegismac/aegis256){ .md-button .try-it }

The test vector A.8.4 of RFC 10032: a 32-byte key and nonce.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/aegismac.html#example-aegis256).

## AEGISMAC-128X2 {#aegis128x2}

```cpp
--8<-- "tests/algorithm_examples/aegismac.cpp:aegis128x2"
```

[Try it in Compiler Explorer](ce:aegismac/aegis128x2){ .md-button .try-it }

The test vector A.8.2 of RFC 10032: the inputs of the first example, another tag.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/aegismac.html#example-aegis128x2).

## The empty input {#empty}

```cpp
--8<-- "tests/algorithm_examples/aegismac.cpp:empty"
```

[Try it in Compiler Explorer](ce:aegismac/empty){ .md-button .try-it }

A finished iterator with nothing pushed: the tag still depends on the key and the nonce.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/aegismac.html#example-empty): the run without
a selection.
