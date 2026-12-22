# Belt

`dataforge/ciphers/belt.hpp`: belt (STB 34.101.31-2020), the block cipher of Belarus, with the modes of the standard.

`int8 | belt(key, mode) / int8` encrypts, `int8 / belt(key, mode) | int8` decrypts. The key has 16, 24 or 32 bytes, a
block 16. The modes `ecb`, `cbc`, `cfb`, `ctr` and `gcm` are those of the other ciphers; the standard adds `dwp` and
`che` with a tag of 8 bytes, `wbl` for a wide block, `kwp` for wrapping a key, `sde` and `bde` for the sectors of a
disk and `fmt` for digits.

The MAC of the standard is on the page [Belt-MAC](beltmac.md). For new data take `dwp` or `che`.


```cpp
--8<-- "tests/algorithm_examples/belt.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/belt.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [Belt reference](https://apps.otok-dev.com/hex/algorithms/en/belt.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## A sentence encrypted {#encrypt}

```cpp
--8<-- "tests/algorithm_examples/belt.cpp:encrypt"
```

[Try it in Compiler Explorer](ce:belt/encrypt){ .md-button .try-it }

CBC with PKCS padding; the C library bee2 has the cipher too.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/belt.html#example-encrypt).

## And back {#decrypt}

```cpp
--8<-- "tests/algorithm_examples/belt.cpp:decrypt"
```

[Try it in Compiler Explorer](ce:belt/decrypt){ .md-button .try-it }

The same quark with the slash on its other side. A wrong key mostly throws, as the padding isn't right.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/belt.html#example-decrypt).

## One block, a published example {#block}

```cpp
--8<-- "tests/algorithm_examples/belt.cpp:block"
```

[Try it in Compiler Explorer](ce:belt/block){ .md-button .try-it }

An example of the standard.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/belt.html#example-block).

## DWP with associated data {#dwp}

```cpp
--8<-- "tests/algorithm_examples/belt.cpp:dwp"
```

[Try it in Compiler Explorer](ce:belt/dwp){ .md-button .try-it }

The last 8 bytes are the tag.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/belt.html#example-dwp).

## Ten digits into ten digits {#fmt}

```cpp
--8<-- "tests/algorithm_examples/belt.cpp:fmt"
```

[Try it in Compiler Explorer](ce:belt/fmt){ .md-button .try-it }

An example of the standard: 0123456789 becomes 6934770352. A byte is one digit.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/belt.html#example-fmt).
