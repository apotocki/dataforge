# CMAC

`dataforge/ciphers/cmac.hpp`: CMAC of NIST SP 800-38B and RFC 4493 (OMAC1) over a block cipher given by its quark
without a mode, `cmac(aes(128, key))` - any cipher of dataforge with a 64 or 128-bit block; include the cipher's header
too. The key is the cipher's, in a length it takes (`aes(128, key)`: 16, 24 or 32 bytes; the 128 is AES's block).
`cmac(cipher, n)` keeps the first `n` bytes of the tag; 0, the default, is the whole block.

A MAC quark takes bytes (`int8`) and gives the tag when the iterator is finished; `| base16l` turns it into hex digits
in lower case (`base16u`: upper case), and without it the bytes themselves come out.

```cpp
--8<-- "tests/algorithm_examples/cmac.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/cmac.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [CMAC reference](https://apps.otok-dev.com/hex/algorithms/en/cmac.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## The example of RFC 4493 {#rfc4493}

```cpp
--8<-- "tests/algorithm_examples/cmac.cpp:rfc4493"
```

[Try it in Compiler Explorer](ce:cmac/rfc4493){ .md-button .try-it }

Example 2 of RFC 4493, AES-CMAC: a full block.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/cmac.html#example-rfc4493): the tag opens
there in a new tab, its 16 bytes `07 0A 16 B4 …`.

## The tag of a part of a file {#part}

```cpp
--8<-- "tests/algorithm_examples/cmac.cpp:part"
```

[Try it in Compiler Explorer](ce:cmac/part){ .md-button .try-it }

Only the bytes pushed count: example 3 of RFC 4493, the last block padded. An iterator takes any number of
pushes before `finish()`: a file can be read and pushed block by block.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/cmac.html#example-part): a selection of
the file.

## AES-256 {#aes256}

```cpp
--8<-- "tests/algorithm_examples/cmac.cpp:aes256"
```

[Try it in Compiler Explorer](ce:cmac/aes256){ .md-button .try-it }

The example of NIST SP 800-38B with a 256-bit key: the tag is still AES's 16-byte block.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/cmac.html#example-aes256).

## 3DES, a 64-bit block {#tdea}

```cpp
--8<-- "tests/algorithm_examples/cmac.cpp:tdea"
```

[Try it in Compiler Explorer](ce:cmac/tdea){ .md-button .try-it }

TDEA with three keys, NIST SP 800-38B: an 8-byte tag.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/cmac.html#example-tdea).

## The MAC of GOST R 34.13-2015 {#gost}

```cpp
--8<-- "tests/algorithm_examples/cmac.cpp:gost"
```

[Try it in Compiler Explorer](ce:cmac/gost){ .md-button .try-it }

Example A.1.6 of the standard: Kuznyechik with an 8-byte tag (`magma(key)` with 4 is its other MAC).
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/cmac.html#example-gost).

## A short key {#shortkey}

```cpp
--8<-- "tests/algorithm_examples/cmac.cpp:shortkey"
```

[Try it in Compiler Explorer](ce:cmac/shortkey){ .md-button .try-it }

Otok Hex pads a short key with zeros to the cipher's length; in code the key is given whole.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/cmac.html#example-shortkey).

## The empty input {#empty}

```cpp
--8<-- "tests/algorithm_examples/cmac.cpp:empty"
```

[Try it in Compiler Explorer](ce:cmac/empty){ .md-button .try-it }

A finished iterator with nothing pushed: example 1 of RFC 4493.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/cmac.html#example-empty): the run without
a selection.
