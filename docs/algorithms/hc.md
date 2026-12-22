# HC-128 and HC-256

`dataforge/ciphers/hc.hpp`: HC-128 and HC-256, the stream ciphers of Hongjun Wu (2004).

`int8 | hc128(key, iv) / int8` encrypts, `int8 / hc128(key, iv) | int8` decrypts; the two do the same. The key and the
IV have 16 bytes each, with `hc256` 32 each. The tables are filled first, so the start is slow and long data go fast.

For new data take [AES](aes.md) in a mode with a tag, or [ChaCha20-Poly1305](chacha20.md): a stream cipher alone
doesn't show a changed byte. A key and an IV must never be used for two messages.


```cpp
--8<-- "tests/algorithm_examples/hc.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/hc.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [HC-128 and HC-256 reference](https://apps.otok-dev.com/hex/algorithms/en/hc.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## A sentence encrypted {#encrypt}

```cpp
--8<-- "tests/algorithm_examples/hc.cpp:encrypt"
```

[Try it in Compiler Explorer](ce:hc/encrypt){ .md-button .try-it }

The output is as long as the input.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/hc.html#example-encrypt).

## And back {#decrypt}

```cpp
--8<-- "tests/algorithm_examples/hc.cpp:decrypt"
```

[Try it in Compiler Explorer](ce:hc/decrypt){ .md-button .try-it }

The same quark with the slash on its other side; a wrong key gives no error.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/hc.html#example-decrypt).

## A published example {#known}

```cpp
--8<-- "tests/algorithm_examples/hc.cpp:known"
```

[Try it in Compiler Explorer](ce:hc/known){ .md-button .try-it }

The first example of the author. Zeros encrypted are the key stream itself.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/hc.html#example-known).

## HC-256 {#hc256}

```cpp
--8<-- "tests/algorithm_examples/hc.cpp:hc256"
```

[Try it in Compiler Explorer](ce:hc/hc256){ .md-button .try-it }

HC-256 is a cipher of its own, not HC-128 with a longer key.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/hc.html#example-hc256).
