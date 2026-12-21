# Skein

The hashes of `dataforge/hashes/skein.hpp`: Skein 1.3 of Ferguson, Lucks, Schneier and their colleagues, a finalist
of the SHA-3 competition, built on the block cipher Threefish. `skein256`, `skein512` and `skein1024` are the three
state sizes; each takes the size of the hash in bits (a multiple of 8, by default the state's, longer is allowed) and
a key of any length, which makes it Skein-MAC: `skein512(256)` is Skein-512-256.

A hash quark takes bytes (`int8`) and gives its bytes when the iterator is finished; `| base16l` turns them into hex
digits in lower case (`base16u`: upper case), and without it the bytes themselves come out (into a
`std::vector<uint8_t>`, an array).

```cpp
--8<-- "tests/algorithm_examples/skein.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/skein.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [Skein reference](https://apps.otok-dev.com/hex/algorithms/en/skein.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## The hash of a text {#abc}

```cpp
--8<-- "tests/algorithm_examples/skein.cpp:abc"
```

[Try it in Compiler Explorer](ce:skein/abc){ .md-button .try-it }

Skein-512-512, the Skein of most tools.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/skein.html#example-abc): the hash opens
there in a new tab, its 64 bytes `8F 5D D9 EC …`.

## The hash of a part of a file {#part}

```cpp
--8<-- "tests/algorithm_examples/skein.cpp:part"
```

[Try it in Compiler Explorer](ce:skein/part){ .md-button .try-it }

Only the bytes pushed count. An iterator takes any number of pushes before `finish()`: a file can be read and pushed
block by block.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/skein.html#example-part): a selection of
the file.

## The example of the Skein paper {#paper}

```cpp
--8<-- "tests/algorithm_examples/skein.cpp:paper"
```

[Try it in Compiler Explorer](ce:skein/paper){ .md-button .try-it }

The first test vector of the Skein 1.3 paper: a check of an implementation.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/skein.html#example-paper).

## Skein-512-256 {#bits256}

```cpp
--8<-- "tests/algorithm_examples/skein.cpp:bits256"
```

[Try it in Compiler Explorer](ce:skein/bits256){ .md-button .try-it }

The size goes into Skein's configuration: Skein-512-256 is not the beginning of Skein-512-512.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/skein.html#example-bits256).

## Skein-256 {#skein256}

```cpp
--8<-- "tests/algorithm_examples/skein.cpp:skein256"
```

[Try it in Compiler Explorer](ce:skein/skein256){ .md-button .try-it }

Skein-256-256: also 32 bytes, but a hash other than Skein-512-256.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/skein.html#example-skein256).

## Skein-1024 {#skein1024}

```cpp
--8<-- "tests/algorithm_examples/skein.cpp:skein1024"
```

[Try it in Compiler Explorer](ce:skein/skein1024){ .md-button .try-it }

Skein-1024-1024: a 128-byte hash.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/skein.html#example-skein1024).

## A MAC with a key {#keyed}

```cpp
--8<-- "tests/algorithm_examples/skein.cpp:keyed"
```

[Try it in Compiler Explorer](ce:skein/keyed){ .md-button .try-it }

Skein-MAC with the key `secret`; another key gives a wholly different tag.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/skein.html#example-keyed).

## The empty input {#empty}

```cpp
--8<-- "tests/algorithm_examples/skein.cpp:empty"
```

[Try it in Compiler Explorer](ce:skein/empty){ .md-button .try-it }

A finished iterator with nothing pushed: the hash of an empty file.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/skein.html#example-empty): the run without
a selection.
