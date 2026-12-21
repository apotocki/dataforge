# Tiger

The hashes of `dataforge/hashes/tiger.hpp`: Tiger of Anderson and Biham, `tiger192_3` (the standard Tiger/192, 3
passes; the hash of Tiger Tree Hash), its beginnings `tiger128_3`, `tiger160_3`, the 4-pass variants `tiger128_4` ..
`tiger192_4`, and Tiger2, padded with 0x80 as MD5 and SHA: `tiger2_128` .. `tiger2_192`. The bytes come out in the
algorithm's order, as the NESSIE vectors print them; the original reference printed each 8 bytes reversed.

A hash quark takes bytes (`int8`) and gives its bytes when the iterator is finished; `| base16l` turns them into hex
digits in lower case, the line `rhash --tiger` prints (`base16u`: upper case), and without it the bytes
themselves come out (into a `std::vector<uint8_t>`, an array).

```cpp
--8<-- "tests/algorithm_examples/tiger.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/tiger.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [Tiger reference](https://apps.otok-dev.com/hex/algorithms/en/tiger.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>



## The hash of a text {#abc}

```cpp
--8<-- "tests/algorithm_examples/tiger.cpp:abc"
```

[Try it in Compiler Explorer](ce:tiger/abc){ .md-button .try-it }

An example of the NESSIE test vectors, a quick check of an implementation.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/tiger.html#example-abc): the hash opens
there in a new tab, its 24 bytes `2A AB 14 84 …`.

## The hash of a part of a file {#part}

```cpp
--8<-- "tests/algorithm_examples/tiger.cpp:part"
```

[Try it in Compiler Explorer](ce:tiger/part){ .md-button .try-it }

Only the bytes pushed count. An iterator takes any number of pushes before `finish()`: a file can be read and pushed
block by block.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/tiger.html#example-part): a selection of
the file.

## A sentence {#fox}

```cpp
--8<-- "tests/algorithm_examples/tiger.cpp:fox"
```

[Try it in Compiler Explorer](ce:tiger/fox){ .md-button .try-it }

The example most references give.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/tiger.html#example-fox).

## A shorter size {#tiger128}

```cpp
--8<-- "tests/algorithm_examples/tiger.cpp:tiger128"
```

[Try it in Compiler Explorer](ce:tiger/tiger128){ .md-button .try-it }

Tiger/128 and Tiger/160 are the beginning of Tiger/192.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/tiger.html#example-tiger128).

## Tiger2 {#tiger2}

```cpp
--8<-- "tests/algorithm_examples/tiger.cpp:tiger2"
```

[Try it in Compiler Explorer](ce:tiger/tiger2){ .md-button .try-it }

Only the padding differs, and every byte of the hash.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/tiger.html#example-tiger2).

## Four passes {#passes4}

```cpp
--8<-- "tests/algorithm_examples/tiger.cpp:passes4"
```

[Try it in Compiler Explorer](ce:tiger/passes4){ .md-button .try-it }

The stronger variant: another hash of the same sentence.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/tiger.html#example-passes4).

## The empty input {#empty}

```cpp
--8<-- "tests/algorithm_examples/tiger.cpp:empty"
```

[Try it in Compiler Explorer](ce:tiger/empty){ .md-button .try-it }

A finished iterator with nothing pushed: the hash of an empty file.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/tiger.html#example-empty): the run without
a selection.
