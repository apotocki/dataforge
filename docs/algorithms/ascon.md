# Ascon

`dataforge/hashes/ascon.hpp`: the hash functions of NIST SP 800-232, the standard of lightweight cryptography:

- `ascon_hash256`: Ascon-Hash256, 32 bytes;
- `ascon_xof128(size)`: Ascon-XOF128, `size` bytes, a shorter output is the beginning of a longer one;
- `ascon_cxof128(size, custom)`: Ascon-CXOF128, the same with a customization string of at most 256 bytes.

The sizes are in bytes, not in bits as those of `shake_128`. The cipher of the same standard, Ascon-AEAD128, is in
`dataforge/ciphers/ascon.hpp`.

A quark takes bytes (`int8`) and gives its bytes when the iterator is finished; `| base16l` turns them into hex
digits in lower case (`base16u`: upper case), and without it the bytes themselves come out (into a
`std::vector<uint8_t>`, an array).


```cpp
--8<-- "tests/algorithm_examples/ascon.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/ascon.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [Ascon reference](https://apps.otok-dev.com/hex/algorithms/en/ascon.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## The hash of a text {#abc}

```cpp
--8<-- "tests/algorithm_examples/ascon.cpp:abc"
```

[Try it in Compiler Explorer](ce:ascon/abc){ .md-button .try-it }

As the reference implementation ascon-c gives it.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/ascon.html#example-abc): the hash opens
there in a new tab.

## The hash of a part of a file {#part}

```cpp
--8<-- "tests/algorithm_examples/ascon.cpp:part"
```

[Try it in Compiler Explorer](ce:ascon/part){ .md-button .try-it }

Only the bytes pushed count. An iterator takes any number of pushes before `finish()`: a file can be read and pushed
block by block.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/ascon.html#example-part): a selection of
the file.

## An output of 32 bytes {#xof}

```cpp
--8<-- "tests/algorithm_examples/ascon.cpp:xof"
```

[Try it in Compiler Explorer](ce:ascon/xof){ .md-button .try-it }

As long as the hash, but another function: nothing in common.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/ascon.html#example-xof).

## A longer output {#longer}

```cpp
--8<-- "tests/algorithm_examples/ascon.cpp:longer"
```

[Try it in Compiler Explorer](ce:ascon/longer){ .md-button .try-it }

It begins with the previous example's 32 bytes: a shorter output is the beginning of a longer one.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/ascon.html#example-longer), where the size is
given in bits.

## A customization string {#custom}

```cpp
--8<-- "tests/algorithm_examples/ascon.cpp:custom"
```

[Try it in Compiler Explorer](ce:ascon/custom){ .md-button .try-it }

Another string gives an unrelated output.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/ascon.html#example-custom).

## A test vector of the authors {#vector}

```cpp
--8<-- "tests/algorithm_examples/ascon.cpp:vector"
```

[Try it in Compiler Explorer](ce:ascon/vector){ .md-button .try-it }

One of the known answers in the ascon-c repository.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/ascon.html#example-vector).

## The empty input {#empty}

```cpp
--8<-- "tests/algorithm_examples/ascon.cpp:empty"
```

[Try it in Compiler Explorer](ce:ascon/empty){ .md-button .try-it }

A finished iterator with nothing pushed: the hash of an empty file.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/ascon.html#example-empty): the run without
a selection.
