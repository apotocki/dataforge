# KMAC

`dataforge/hashes/kmac.hpp`: KMAC of NIST SP 800-185, the MAC on Keccak (cSHAKE): `kmac128(key, size)` and
`kmac256(key, size)`, a customization string as the third argument, `kmacxof128` / `kmacxof256` for the XOF variants.
The key may have any length (a string, a span of bytes); the size is in bytes (SP 800-185's L is 8 times it). KMAC
binds the size into the tag, the XOF variants don't: a shorter output of them is the start of a longer one.

A MAC quark takes bytes (`int8`) and gives the tag when the iterator is finished; `| base16l` turns it into hex digits
in lower case (`base16u`: upper case), and without it the bytes themselves come out.

```cpp
--8<-- "tests/algorithm_examples/kmac.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/kmac.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [KMAC reference](https://apps.otok-dev.com/hex/algorithms/en/kmac.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## The first example of NIST {#nist}

```cpp
--8<-- "tests/algorithm_examples/kmac.cpp:nist"
```

[Try it in Compiler Explorer](ce:kmac/nist){ .md-button .try-it }

Sample 1 of NIST's KMAC examples: KMAC128, a 32-byte key, no customization string.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/kmac.html#example-nist): the tag opens
there in a new tab, its 32 bytes `E5 78 0B 0D …`.

## A customization string {#custom}

```cpp
--8<-- "tests/algorithm_examples/kmac.cpp:custom"
```

[Try it in Compiler Explorer](ce:kmac/custom){ .md-button .try-it }

Sample 2 of NIST: the customization string gives another tag for the same key and data.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/kmac.html#example-custom).

## The tag of a part of a file {#part}

```cpp
--8<-- "tests/algorithm_examples/kmac.cpp:part"
```

[Try it in Compiler Explorer](ce:kmac/part){ .md-button .try-it }

Only the bytes pushed count. An iterator takes any number of pushes before `finish()`: a file can be read and pushed
block by block.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/kmac.html#example-part): a selection of
the file.

## KMAC256 {#kmac256}

```cpp
--8<-- "tests/algorithm_examples/kmac.cpp:kmac256"
```

[Try it in Compiler Explorer](ce:kmac/kmac256){ .md-button .try-it }

Sample 4 of NIST: KMAC256 with a 64-byte tag.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/kmac.html#example-kmac256).

## A shorter tag {#shorter}

```cpp
--8<-- "tests/algorithm_examples/kmac.cpp:shorter"
```

[Try it in Compiler Explorer](ce:kmac/shorter){ .md-button .try-it }

A 16-byte KMAC tag is not the start of the 32-byte one: the size is mixed in.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/kmac.html#example-shorter).

## KMACXOF128 {#xof}

```cpp
--8<-- "tests/algorithm_examples/kmac.cpp:xof"
```

[Try it in Compiler Explorer](ce:kmac/xof){ .md-button .try-it }

Sample 1 of NIST's KMACXOF examples: the XOF variant, whose shorter outputs are prefixes.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/kmac.html#example-xof).

## The empty input {#empty}

```cpp
--8<-- "tests/algorithm_examples/kmac.cpp:empty"
```

[Try it in Compiler Explorer](ce:kmac/empty){ .md-button .try-it }

A finished iterator with nothing pushed: the tag of nothing still depends on the key.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/kmac.html#example-empty): the run without
a selection.
