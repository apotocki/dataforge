# Base58

`dataforge/base_xx/base58.hpp`: the bytes as one big number in base 58, in four alphabets.

- `base58(type)` - the bytes alone; `base58check(type)` - with a checksum, the first 4 bytes of their double SHA-256;
- `type` - `base58_type::BITCOIN` (also `IPFS`), `FLICKR`, `GMP` or `RIPPLE`.

`int8 | base58(type)` encodes, `base58(type) | int8` decodes; each zero byte at the start is one first digit of the
alphabet. A character the alphabet hasn't or a wrong checksum throws. The time grows with the square of the size: it is
for keys, hashes and addresses, not for files.


```cpp
--8<-- "tests/algorithm_examples/base58.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/base58.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [Base58 reference](https://apps.otok-dev.com/hex/algorithms/en/base58.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## Encoding a text {#text}

```cpp
--8<-- "tests/algorithm_examples/base58.cpp:text"
```

[Try it in Compiler Explorer](ce:base58/text){ .md-button .try-it }

The bytes are one big number, written in base 58.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/base58.html#example-text).

## Zero bytes at the start {#zeros}

```cpp
--8<-- "tests/algorithm_examples/base58.cpp:zeros"
```

[Try it in Compiler Explorer](ce:base58/zeros){ .md-button .try-it }

A number has no zeros at its start, so they are written apart.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/base58.html#example-zeros).

## Another alphabet {#flickr}

```cpp
--8<-- "tests/algorithm_examples/base58.cpp:flickr"
```

[Try it in Compiler Explorer](ce:base58/flickr){ .md-button .try-it }

The digits, then the small letters, then the capitals.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/base58.html#example-flickr).

## A Bitcoin address verified {#address}

```cpp
--8<-- "tests/algorithm_examples/base58.cpp:address"
```

[Try it in Compiler Explorer](ce:base58/address){ .md-button .try-it }

The checksum is verified and left out of the result; a wrong one throws.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/base58.html#example-address): a selection of
the file.

## An address made from its hash {#check}

```cpp
--8<-- "tests/algorithm_examples/base58.cpp:check"
```

[Try it in Compiler Explorer](ce:base58/check){ .md-button .try-it }

Four bytes of the double SHA-256 are appended before the encoding.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/base58.html#example-check).

## An XRP Ledger account {#ripple}

```cpp
--8<-- "tests/algorithm_examples/base58.cpp:ripple"
```

[Try it in Compiler Explorer](ce:base58/ripple){ .md-button .try-it }

The same check, the digits in another order.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/base58.html#example-ripple).

## The hash in an IPFS address {#ipfs}

```cpp
--8<-- "tests/algorithm_examples/base58.cpp:ipfs"
```

[Try it in Compiler Explorer](ce:base58/ipfs){ .md-button .try-it }

No checksum here: `base58`, not `base58check`.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/base58.html#example-ipfs).
