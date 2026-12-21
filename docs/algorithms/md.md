# MD2, MD4 and MD5

Ron Rivest's "message digest" hash functions of RFC 1319, 1320 and 1321: the quarks `md2`, `md4` and `md5`, each giving
16 bytes. MD5 is still everywhere (`md5sum` files, ETags, finding duplicates), but all three are broken: two inputs with
the same MD5 take seconds to make. Use them to detect accidental damage and to compare with published hashes; for
anything new take [SHA-256](sha2.md).

A hash quark takes bytes (`int8`) and gives its bytes when the iterator is finished; `| base16l` turns them into hex
digits in lower case, the line `md5sum` prints (`base16u`: upper case), and without it the bytes themselves come out
(into a `std::vector<uint8_t>`, an array).

```cpp
--8<-- "tests/algorithm_examples/md.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/md.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [MD2/MD4/MD5 reference](https://apps.otok-dev.com/hex/algorithms/en/md.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>

## The MD5 of a text {#abc}

```cpp
--8<-- "tests/algorithm_examples/md.cpp:abc"
```

[Try it in Compiler Explorer](ce:md/abc){ .md-button .try-it }

An example of RFC 1321, a quick check of an implementation.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/md.html#example-abc): the hash opens
there in a new tab, its 16 bytes `90 01 50 98 …`.

## The MD5 of a part of a file {#part}

```cpp
--8<-- "tests/algorithm_examples/md.cpp:part"
```

[Try it in Compiler Explorer](ce:md/part){ .md-button .try-it }

Only the bytes pushed count. An iterator takes any number of pushes before `finish()`: a file can be read and pushed
block by block.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/md.html#example-part): a selection of
the file.

## MD4 {#md4}

```cpp
--8<-- "tests/algorithm_examples/md.cpp:md4"
```

[Try it in Compiler Explorer](ce:md/md4){ .md-button .try-it }

The example of RFC 1320: 16 bytes again, nothing in common with the MD5 of the same text.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/md.html#example-md4): the Hash Type row
set to MD4.

## MD2 {#md2}

```cpp
--8<-- "tests/algorithm_examples/md.cpp:md2"
```

[Try it in Compiler Explorer](ce:md/md2){ .md-button .try-it }

The example of RFC 1319.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/md.html#example-md2).

## The empty input {#empty}

```cpp
--8<-- "tests/algorithm_examples/md.cpp:empty"
```

[Try it in Compiler Explorer](ce:md/empty){ .md-button .try-it }

A finished iterator with nothing pushed: the MD5 of an empty file.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/md.html#example-empty): the run without
a selection.
