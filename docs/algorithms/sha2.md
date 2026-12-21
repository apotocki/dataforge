# SHA-2

The hash functions of FIPS 180-4: `sha224`, `sha256`, `sha384`, `sha512`, `sha512_224` and `sha512_256`. A hash turns
data of any size into a value of a fixed size (28 to 64 bytes); nobody knows how to find two inputs with the same hash,
so a published hash proves that a downloaded file is the author's.

A hash quark takes bytes (`int8`) and gives its bytes when the iterator is finished; `| base16l` turns them into hex
digits in lower case, the line `sha256sum` prints (`base16u`: upper case), and without it the bytes themselves come
out (into a `std::vector<uint8_t>`, an array).

```cpp
--8<-- "tests/algorithm_examples/sha2.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/sha2.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [SHA-2 reference](https://apps.otok-dev.com/hex/algorithms/en/sha2.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>

## The hash of a text {#abc}

```cpp
--8<-- "tests/algorithm_examples/sha2.cpp:abc"
```

[Try it in Compiler Explorer](ce:sha2/abc){ .md-button .try-it }

The example of FIPS 180-4, a quick check of an implementation.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/sha2.html#example-abc): the hash opens
there in a new tab, its 32 bytes `BA 78 16 BF …`.

## The hash of a part of a file {#part}

```cpp
--8<-- "tests/algorithm_examples/sha2.cpp:part"
```

[Try it in Compiler Explorer](ce:sha2/part){ .md-button .try-it }

Only the bytes pushed count. An iterator takes any number of pushes before `finish()`: a file can be read and pushed
block by block.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/sha2.html#example-part): a selection of
the file.

## The empty input {#empty}

```cpp
--8<-- "tests/algorithm_examples/sha2.cpp:empty"
```

[Try it in Compiler Explorer](ce:sha2/empty){ .md-button .try-it }

A finished iterator with nothing pushed: the hash of an empty file.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/sha2.html#example-empty): the run without
a selection.

## Another member: SHA-512 {#sha512}

```cpp
--8<-- "tests/algorithm_examples/sha2.cpp:sha512"
```

[Try it in Compiler Explorer](ce:sha2/sha512){ .md-button .try-it }

A shorter member isn't the beginning of a longer one: each starts from values of its own.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/sha2.html#example-sha512).
