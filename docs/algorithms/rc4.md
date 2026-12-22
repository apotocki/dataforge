# RC4

`dataforge/ciphers/rc4.hpp`: RC4, the stream cipher of Ron Rivest (1987).

`int8 | rc4(key) / int8` encrypts, `int8 / rc4(key) | int8` decrypts; the two do the same. The key has 1 to 256 bytes.
A second argument is the number of the first bytes of the key stream to drop; `rc4_qrk(key, n, skip_bits)` makes the
variant with words of n bits too.

RC4 is broken: take it only to read old data, and [AES](aes.md) for new.


```cpp
--8<-- "tests/algorithm_examples/rc4.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/rc4.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [RC4 reference](https://apps.otok-dev.com/hex/algorithms/en/rc4.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## A sentence encrypted {#encrypt}

```cpp
--8<-- "tests/algorithm_examples/rc4.cpp:encrypt"
```

[Try it in Compiler Explorer](ce:rc4/encrypt){ .md-button .try-it }

The output is as long as the input. The key is referred to, not copied: it must outlive the quark.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/rc4.html#example-encrypt).

## And back {#decrypt}

```cpp
--8<-- "tests/algorithm_examples/rc4.cpp:decrypt"
```

[Try it in Compiler Explorer](ce:rc4/decrypt){ .md-button .try-it }

The same quark with the slash on its other side; a wrong key gives no error.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/rc4.html#example-decrypt).

## A published example {#known}

```cpp
--8<-- "tests/algorithm_examples/rc4.cpp:known"
```

[Try it in Compiler Explorer](ce:rc4/known){ .md-button .try-it }

The example of Wikipedia, the key is a text.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/rc4.html#example-known).

## RC4-drop[768] {#drop}

```cpp
--8<-- "tests/algorithm_examples/rc4.cpp:drop"
```

[Try it in Compiler Explorer](ce:rc4/drop){ .md-button .try-it }

The first 768 bytes of the key stream, the weakest, are thrown away.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/rc4.html#example-drop).
