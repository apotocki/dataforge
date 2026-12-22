# scrypt

`dataforge/hashes/scrypt.hpp`: scrypt of RFC 7914, a key from a password that takes memory as well as time:
`scrypt(salt, N, r, p, size)`. N is a power of two above 1, the memory is 128 * r * N bytes, allocated for the
derivation; the p lanes are computed one after another. Wrong parameters throw `std::invalid_argument`.

The quark takes the password as bytes (`int8`) and gives the key when the iterator is finished; `| base16l` turns it into
hex digits, and without it the bytes themselves come out. The function `scrypt(password, salt, N, r, p, size)` returns a
`std::vector<unsigned char>`. Both take a progress callback as the last argument: it may cancel a long derivation.


```cpp
--8<-- "tests/algorithm_examples/scrypt.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/scrypt.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [scrypt reference](https://apps.otok-dev.com/hex/algorithms/en/scrypt.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## A key from a password {#rfc7914}

```cpp
--8<-- "tests/algorithm_examples/scrypt.cpp:rfc7914"
```

[Try it in Compiler Explorer](ce:scrypt/rfc7914){ .md-button .try-it }

The third vector of RFC 7914: 16 MiB of memory.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/scrypt.html#example-rfc7914): the key opens
there in a new tab.

## The password as a part of a file {#part}

```cpp
--8<-- "tests/algorithm_examples/scrypt.cpp:part"
```

[Try it in Compiler Explorer](ce:scrypt/part){ .md-button .try-it }

Only the bytes pushed count; the password may come in several pushes.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/scrypt.html#example-part): a selection of
the file.

## 16 lanes {#lanes}

```cpp
--8<-- "tests/algorithm_examples/scrypt.cpp:lanes"
```

[Try it in Compiler Explorer](ce:scrypt/lanes){ .md-button .try-it }

The second vector of RFC 7914: the lanes are computed one after another.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/scrypt.html#example-lanes).

## The proof of work of Litecoin's first block {#litecoin}

```cpp
--8<-- "tests/algorithm_examples/scrypt.cpp:litecoin"
```

[Try it in Compiler Explorer](ce:scrypt/litecoin){ .md-button .try-it }

The block's header is both the password and the salt; N = 1024, r = 1, p = 1.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/scrypt.html#example-litecoin).

## The empty input {#empty}

```cpp
--8<-- "tests/algorithm_examples/scrypt.cpp:empty"
```

[Try it in Compiler Explorer](ce:scrypt/empty){ .md-button .try-it }

The first vector of RFC 7914: an empty password and an empty salt.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/scrypt.html#example-empty): the run without
a selection.
