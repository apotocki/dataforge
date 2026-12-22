# GMAC

`dataforge/ciphers/gmac.hpp`: GMAC of NIST SP 800-38D, the GCM tag of data that is not encrypted, over a block
cipher given by its quark without a mode, `gmac(aes(128, key), iv)` - any cipher of dataforge with a 128-bit block;
include the cipher's header too. The key is the cipher's, in a length it takes (`aes(128, key)`: 16, 24 or 32 bytes;
the 128 is AES's block). The IV may have any non-empty size, 12 bytes is the usual one; it must be unique for each
message under a key, so a converter authenticates one message and refuses a second. `gmac(cipher, iv, n)` keeps the
first `n` bytes of the tag (16, the default, 15, 14, 13, 12, 8 or 4).

A MAC quark takes bytes (`int8`) and gives the tag when the iterator is finished; `| base16l` turns it into hex digits
in lower case (`base16u`: upper case), and without it the bytes themselves come out.

```cpp
--8<-- "tests/algorithm_examples/gmac.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/gmac.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [GMAC reference](https://apps.otok-dev.com/hex/algorithms/en/gmac.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## A sentence {#fox}

```cpp
--8<-- "tests/algorithm_examples/gmac.cpp:fox"
```

[Try it in Compiler Explorer](ce:gmac/fox){ .md-button .try-it }

AES-128-GMAC of a sentence, the key of the bytes 0 to 15 and the IV of the GCM specification's examples.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/gmac.html#example-fox): the tag opens
there in a new tab, its 16 bytes `04 DE 82 C1 …`.

## The tag of a part of a file {#part}

```cpp
--8<-- "tests/algorithm_examples/gmac.cpp:part"
```

[Try it in Compiler Explorer](ce:gmac/part){ .md-button .try-it }

Only the bytes pushed count. An iterator takes any number of pushes before `finish()`: a file can be read and pushed
block by block.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/gmac.html#example-part): a selection of
the file.

## Another IV {#otheriv}

```cpp
--8<-- "tests/algorithm_examples/gmac.cpp:otheriv"
```

[Try it in Compiler Explorer](ce:gmac/otheriv){ .md-button .try-it }

The same data and key with another IV give another tag: each message gets its own IV.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/gmac.html#example-otheriv).

## AES-256 {#aes256}

```cpp
--8<-- "tests/algorithm_examples/gmac.cpp:aes256"
```

[Try it in Compiler Explorer](ce:gmac/aes256){ .md-button .try-it }

A 256-bit key, the same 16-byte tag: AES's block.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/gmac.html#example-aes256).

## A 12-byte tag {#tag12}

```cpp
--8<-- "tests/algorithm_examples/gmac.cpp:tag12"
```

[Try it in Compiler Explorer](ce:gmac/tag12){ .md-button .try-it }

The tag cut to 12 bytes: the first 12 of the whole one.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/gmac.html#example-tag12).

## SM4 {#sm4}

```cpp
--8<-- "tests/algorithm_examples/gmac.cpp:sm4"
```

[Try it in Compiler Explorer](ce:gmac/sm4){ .md-button .try-it }

China's block cipher, as in TLS 1.3's SM4-GCM (RFC 8998): any 128-bit cipher of dataforge works the same way.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/gmac.html#example-sm4).

## The empty input {#empty}

```cpp
--8<-- "tests/algorithm_examples/gmac.cpp:empty"
```

[Try it in Compiler Explorer](ce:gmac/empty){ .md-button .try-it }

A finished iterator with nothing pushed: test case 1 of the GCM specification, the zero key and IV.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/gmac.html#example-empty): the run without
a selection.
