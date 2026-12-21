# SHA-3

The hash functions of FIPS 202: `sha3_224`, `sha3_256`, `sha3_384` and `sha3_512` (the extendable-output `shake_128(d)` /
`shake_256(d)` are in the same header). SHA-3 is Keccak, a sponge, built wholly unlike [SHA-2](sha2.md): the same sizes,
other hashes. It isn't Ethereum's Keccak-256 either, which pads as the competition's Keccak did.

A hash quark takes bytes (`int8`) and gives its bytes when the iterator is finished; `| base16l` turns them into hex
digits in lower case, the line `sha3sum -a 256` prints (`base16u`: upper case), and without it the bytes themselves come
out (into a `std::vector<uint8_t>`, an array).

```cpp
--8<-- "tests/algorithm_examples/sha3.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/sha3.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [SHA-3 reference](https://apps.otok-dev.com/hex/algorithms/en/sha3.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>

## The hash of a text {#abc}

```cpp
--8<-- "tests/algorithm_examples/sha3.cpp:abc"
```

[Try it in Compiler Explorer](ce:sha3/abc){ .md-button .try-it }

The example of NIST's test vectors, a quick check of an implementation.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/sha3.html#example-abc): the hash opens
there in a new tab, its 32 bytes `3A 98 5D A7 …`.

## The hash of a part of a file {#part}

```cpp
--8<-- "tests/algorithm_examples/sha3.cpp:part"
```

[Try it in Compiler Explorer](ce:sha3/part){ .md-button .try-it }

Only the bytes pushed count. An iterator takes any number of pushes before `finish()`: a file can be read and pushed
block by block.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/sha3.html#example-part): a selection of
the file.

## The empty input {#empty}

```cpp
--8<-- "tests/algorithm_examples/sha3.cpp:empty"
```

[Try it in Compiler Explorer](ce:sha3/empty){ .md-button .try-it }

A finished iterator with nothing pushed: the hash of an empty file.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/sha3.html#example-empty): the run without
a selection.

## Another member: SHA3-512 {#sha3512}

```cpp
--8<-- "tests/algorithm_examples/sha3.cpp:sha3512"
```

[Try it in Compiler Explorer](ce:sha3/sha3512){ .md-button .try-it }

A shorter member isn't the beginning of a longer one: each has a sponge rate and a padding of its own.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/sha3.html#example-sha3512).
