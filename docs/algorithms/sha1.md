# SHA-1

The 20-byte hash function of FIPS 180: the quark `sha1`. It was the hash of certificates, signatures and downloads for
twenty years, and Git still names its objects by it, but it is broken: two inputs with the same SHA-1 can be made
(SHAttered, 2017). Use it to compare with a hash already published in SHA-1; for anything new take
[SHA-256](sha2.md).

A hash quark takes bytes (`int8`) and gives its bytes when the iterator is finished; `| base16l` turns them into hex
digits in lower case, the line `sha1sum` prints (`base16u`: upper case), and without it the bytes themselves come out
(into a `std::vector<uint8_t>`, an array).

```cpp
--8<-- "tests/algorithm_examples/sha1.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/sha1.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [SHA-1 reference](https://apps.otok-dev.com/hex/algorithms/en/sha1.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>

## The hash of a text {#abc}

```cpp
--8<-- "tests/algorithm_examples/sha1.cpp:abc"
```

[Try it in Compiler Explorer](ce:sha1/abc){ .md-button .try-it }

The example of FIPS 180, a quick check of an implementation.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/sha1.html#example-abc): the hash opens
there in a new tab, its 20 bytes `A9 99 3E 36 …`.

## The hash of a part of a file {#part}

```cpp
--8<-- "tests/algorithm_examples/sha1.cpp:part"
```

[Try it in Compiler Explorer](ce:sha1/part){ .md-button .try-it }

Only the bytes pushed count. An iterator takes any number of pushes before `finish()`: a file can be read and pushed
block by block.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/sha1.html#example-part): a selection of
the file.

## More than one block {#long}

```cpp
--8<-- "tests/algorithm_examples/sha1.cpp:long"
```

[Try it in Compiler Explorer](ce:sha1/long){ .md-button .try-it }

SHA-1 reads 64-byte blocks, and the padding with the length takes at least 9 more bytes: these 56 bytes need two
blocks. The second example of FIPS 180.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/sha1.html#example-long).

## The empty input {#empty}

```cpp
--8<-- "tests/algorithm_examples/sha1.cpp:empty"
```

[Try it in Compiler Explorer](ce:sha1/empty){ .md-button .try-it }

A finished iterator with nothing pushed: the hash of an empty file.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/sha1.html#example-empty): the run without
a selection.
