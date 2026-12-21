# MD6

The hash of `dataforge/hashes/md6.hpp`: MD6 of Rivest's team (2008, a SHA-3 candidate), a tree of compressions over
blocks of 512 bytes. `md6(bits, rounds = 0, key = {}, l = -1)` takes the size of the hash, 1 to 512 bits; the rounds
(0 - MD6's own, 40 + bits / 4, at least 80 with a key); a key of up to 64 bytes, which makes it a MAC; and the mode
control L, the height of the tree (-1 - 64, the full tree; 0 - the sequential mode).

A hash quark takes bytes (`int8`) and gives its bytes when the iterator is finished; `| base16l` turns them into hex
digits in lower case (`base16u`: upper case), and without it the bytes themselves come out (into a
`std::vector<uint8_t>`, an array).

```cpp
--8<-- "tests/algorithm_examples/md6.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/md6.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [MD6 reference](https://apps.otok-dev.com/hex/algorithms/en/md6.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>



## The hash of a text {#abc}

```cpp
--8<-- "tests/algorithm_examples/md6.cpp:abc"
```

[Try it in Compiler Explorer](ce:md6/abc){ .md-button .try-it }

MD6-256 with its own rounds and the full tree.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/md6.html#example-abc): the hash opens
there in a new tab, its 32 bytes `23 06 37 D4 …`.

## The hash of a part of a file {#part}

```cpp
--8<-- "tests/algorithm_examples/md6.cpp:part"
```

[Try it in Compiler Explorer](ce:md6/part){ .md-button .try-it }

Only the bytes pushed count. An iterator takes any number of pushes before `finish()`: a file can be read and pushed
block by block.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/md6.html#example-part): a selection of
the file.

## MD6-512 {#bits512}

```cpp
--8<-- "tests/algorithm_examples/md6.cpp:bits512"
```

[Try it in Compiler Explorer](ce:md6/bits512){ .md-button .try-it }

The size goes into every compression: MD6-512 is a hash of its own, not a longer MD6-256.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/md6.html#example-bits512).

## A MAC with a key {#keyed}

```cpp
--8<-- "tests/algorithm_examples/md6.cpp:keyed"
```

[Try it in Compiler Explorer](ce:md6/keyed){ .md-button .try-it }

The key of the MD6 report's examples; another key gives a wholly different tag.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/md6.html#example-keyed).

## Five rounds {#rounds}

```cpp
--8<-- "tests/algorithm_examples/md6.cpp:rounds"
```

[Try it in Compiler Explorer](ce:md6/rounds){ .md-button .try-it }

The example of the MD6 report, which shows every step of it: far too few rounds to be secure, a check of an
implementation.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/md6.html#example-rounds).

## The sequential mode {#sequential}

```cpp
--8<-- "tests/algorithm_examples/md6.cpp:sequential"
```

[Try it in Compiler Explorer](ce:md6/sequential){ .md-button .try-it }

L = 0: one chain of compressions in place of the tree, another hash even of an input this short.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/md6.html#example-sequential).

## The empty input {#empty}

```cpp
--8<-- "tests/algorithm_examples/md6.cpp:empty"
```

[Try it in Compiler Explorer](ce:md6/empty){ .md-button .try-it }

A finished iterator with nothing pushed: the hash of an empty file.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/md6.html#example-empty): the run without
a selection.
