# Streebog

The hashes of `dataforge/hashes/streebog.hpp`: Streebog of GOST R 34.11-2012 (GOST 34.11-2018, RFC 6986, ISO/IEC
10118-3), `streebog256` and `streebog512`, the hashes of the Russian signatures and certificates. The bytes come out in
the order the algorithm writes them, as OpenSSL's gost engine prints them; the standard prints its examples as numbers,
the last byte first.

A hash quark takes bytes (`int8`) and gives its bytes when the iterator is finished; `| base16l` turns them into hex
digits in lower case (`base16u`: upper case), and without it the bytes themselves come out (into a
`std::vector<uint8_t>`, an array).

```cpp
--8<-- "tests/algorithm_examples/streebog.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/streebog.cpp`), so it compiles and gives the
result shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [Streebog reference](https://apps.otok-dev.com/hex/algorithms/en/streebog.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## The example of the standard {#m1}

```cpp
--8<-- "tests/algorithm_examples/streebog.cpp:m1"
```

[Try it in Compiler Explorer](ce:streebog/m1){ .md-button .try-it }

The first example of GOST R 34.11-2012, the 63 digits.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/streebog.html#example-m1): the hash opens
there in a new tab, its 32 bytes `9D 15 1E EF …`.

## The hash of a part of a file {#part}

```cpp
--8<-- "tests/algorithm_examples/streebog.cpp:part"
```

[Try it in Compiler Explorer](ce:streebog/part){ .md-button .try-it }

Only the bytes pushed count. An iterator takes any number of pushes before `finish()`: a file can be read and pushed
block by block.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/streebog.html#example-part): a selection of
the file.

## Streebog-512 {#m1bits512}

```cpp
--8<-- "tests/algorithm_examples/streebog.cpp:m1bits512"
```

[Try it in Compiler Explorer](ce:streebog/m1bits512){ .md-button .try-it }

The same example with 512 bits: a hash of its own, not a longer Streebog-256.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/streebog.html#example-m1bits512).

## The second example: the Tale of Igor's Campaign {#m2}

```cpp
--8<-- "tests/algorithm_examples/streebog.cpp:m2"
```

[Try it in Compiler Explorer](ce:streebog/m2){ .md-button .try-it }

The standard's second example, 72 bytes of a line of the Tale of Igor's Campaign in Windows-1251.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/streebog.html#example-m2).

## The empty input {#empty}

```cpp
--8<-- "tests/algorithm_examples/streebog.cpp:empty"
```

[Try it in Compiler Explorer](ce:streebog/empty){ .md-button .try-it }

A finished iterator with nothing pushed: the hash of an empty file.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/streebog.html#example-empty): the run without
a selection.
