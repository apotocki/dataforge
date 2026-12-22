# SipHash

`dataforge/hashes/siphash.hpp`: SipHash of Aumasson and Bernstein, a fast keyed hash of short inputs with a 16-byte
key: `siphash(key)` (SipHash-2-4, an 8-byte tag), `siphash128(key)` (16 bytes), `siphash(key, 1, 3)` for other rounds.
The tag bytes are the 64-bit words in little-endian order, as the reference code outputs them; a hash table that wants
the number reads them so.

A MAC quark takes bytes (`int8`) and gives the tag when the iterator is finished; `| base16l` turns it into hex digits
in lower case (`base16u`: upper case), and without it the bytes themselves come out.

```cpp
--8<-- "tests/algorithm_examples/siphash.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/siphash.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [SipHash reference](https://apps.otok-dev.com/hex/algorithms/en/siphash.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## The example of the paper {#paper}

```cpp
--8<-- "tests/algorithm_examples/siphash.cpp:paper"
```

[Try it in Compiler Explorer](ce:siphash/paper){ .md-button .try-it }

The example of the SipHash paper: the number `a129ca6149be45e5` as its little-endian bytes.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/siphash.html#example-paper): the tag opens
there in a new tab, its 8 bytes `E5 45 BE 49 …`.

## The tag of a part of a file {#part}

```cpp
--8<-- "tests/algorithm_examples/siphash.cpp:part"
```

[Try it in Compiler Explorer](ce:siphash/part){ .md-button .try-it }

Only the bytes pushed count. An iterator takes any number of pushes before `finish()`: a file can be read and pushed
block by block.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/siphash.html#example-part): a selection of
the file.

## SipHash128 {#sip128}

```cpp
--8<-- "tests/algorithm_examples/siphash.cpp:sip128"
```

[Try it in Compiler Explorer](ce:siphash/sip128){ .md-button .try-it }

The 16-byte variant: a test vector of the reference code.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/siphash.html#example-sip128).

## SipHash-1-3 {#sip13}

```cpp
--8<-- "tests/algorithm_examples/siphash.cpp:sip13"
```

[Try it in Compiler Explorer](ce:siphash/sip13){ .md-button .try-it }

Fewer rounds, another tag: the variant of the hash tables of Python and Rust.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/siphash.html#example-sip13).

## A text and a text key {#text}

```cpp
--8<-- "tests/algorithm_examples/siphash.cpp:text"
```

[Try it in Compiler Explorer](ce:siphash/text){ .md-button .try-it }

A string as the key: its 16 bytes.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/siphash.html#example-text).

## The empty input {#empty}

```cpp
--8<-- "tests/algorithm_examples/siphash.cpp:empty"
```

[Try it in Compiler Explorer](ce:siphash/empty){ .md-button .try-it }

A finished iterator with nothing pushed: the first test vector of the reference code.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/siphash.html#example-empty): the run without
a selection.
