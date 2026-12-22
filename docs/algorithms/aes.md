# AES

`dataforge/ciphers/aes.hpp`: AES (FIPS 197) and Rijndael with blocks of 192 and 256 bits.

`int8 | aes(128, key, mode) / int8` encrypts, `int8 / aes(128, key, mode) | int8` decrypts. The key has 16, 24 or 32 bytes; the
modes are in `dataforge/ciphers/modes.hpp`: `ecb`, `cbc`, `pcbc`, `cfb`, `cfb8`, `cfb1`, `ofb`, `ctr`, `gcm`, `ccm`, `ocb`, `eax`,
`siv`, `gcm_siv`, `xts`, `kw`, `kwp`. The key, IV and associated data are referred to, not copied: they must outlive the
quark.


```cpp
--8<-- "tests/algorithm_examples/aes.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/aes.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [AES reference](https://apps.otok-dev.com/hex/algorithms/en/aes.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## A sentence encrypted {#encrypt}

```cpp
--8<-- "tests/algorithm_examples/aes.cpp:encrypt"
```

[Try it in Compiler Explorer](ce:aes/encrypt){ .md-button .try-it }

AES-256: the size of the key makes it, the first argument is the block, 128 bits.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/aes.html#example-encrypt).

## And back {#decrypt}

```cpp
--8<-- "tests/algorithm_examples/aes.cpp:decrypt"
```

[Try it in Compiler Explorer](ce:aes/decrypt){ .md-button .try-it }

The same quark with the slash on its other side; a wrong padding throws.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/aes.html#example-decrypt).

## One block, the example of the standard {#block}

```cpp
--8<-- "tests/algorithm_examples/aes.cpp:block"
```

[Try it in Compiler Explorer](ce:aes/block){ .md-button .try-it }

FIPS 197, C.3. `ecb()` fills the last block with zeros, a whole one stays as it is.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/aes.html#example-block).

## CTR {#ctr}

```cpp
--8<-- "tests/algorithm_examples/aes.cpp:ctr"
```

[Try it in Compiler Explorer](ce:aes/ctr){ .md-button .try-it }

`ctr`, `cfb` and `ofb` have no padding by default: the output is as long as the input.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/aes.html#example-ctr).

## GCM with associated data {#gcm}

```cpp
--8<-- "tests/algorithm_examples/aes.cpp:gcm"
```

[Try it in Compiler Explorer](ce:aes/gcm){ .md-button .try-it }

The tag of 16 bytes comes after the data. Decryption gives the data out as it goes and checks the tag in `finish()`, which throws: use nothing before that.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/aes.html#example-gcm).

## XTS: a sector of a disk {#xts}

```cpp
--8<-- "tests/algorithm_examples/aes.cpp:xts"
```

[Try it in Compiler Explorer](ce:aes/xts){ .md-button .try-it }

Sector 7; a third argument cuts the input into sectors of that size.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/aes.html#example-xts).

## KW: a key encrypted with a key {#keywrap}

```cpp
--8<-- "tests/algorithm_examples/aes.cpp:keywrap"
```

[Try it in Compiler Explorer](ce:aes/keywrap){ .md-button .try-it }

RFC 3394, 4.1; `kwp()` takes a key of any size (RFC 5649).
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/aes.html#example-keywrap).
