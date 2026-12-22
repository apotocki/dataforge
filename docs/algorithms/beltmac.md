# BELT-MAC

`dataforge/ciphers/belt.hpp`: belt-mac of STB 34.101.31-2020, Belarus's standard, the MAC of the belt block cipher:
`belt_mac(key)` with a 16, 24 or 32-byte key (a shorter one is extended as the standard says), an 8-byte tag. The
examples write the tag with `base16u`, in upper case, as the standard prints it.

A MAC quark takes bytes (`int8`) and gives the tag when the iterator is finished; `| base16l` turns it into hex digits
in lower case (`base16u`: upper case), and without it the bytes themselves come out.

```cpp
--8<-- "tests/algorithm_examples/beltmac.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/beltmac.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [BELT-MAC reference](https://apps.otok-dev.com/hex/algorithms/en/beltmac.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## The example of the standard {#stb}

```cpp
--8<-- "tests/algorithm_examples/beltmac.cpp:stb"
```

[Try it in Compiler Explorer](ce:beltmac/stb){ .md-button .try-it }

Example A.17 of STB 34.101.31-2020: its data and key are bytes of the cipher's table H; the last block is padded.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/beltmac.html#example-stb): the tag opens
there in a new tab, its 8 bytes `72 60 DA 60 …`.

## A full last block {#full}

```cpp
--8<-- "tests/algorithm_examples/beltmac.cpp:full"
```

[Try it in Compiler Explorer](ce:beltmac/full){ .md-button .try-it }

The second MAC of example A.17: three full blocks.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/beltmac.html#example-full).

## The tag of a part of a file {#part}

```cpp
--8<-- "tests/algorithm_examples/beltmac.cpp:part"
```

[Try it in Compiler Explorer](ce:beltmac/part){ .md-button .try-it }

Only the bytes pushed count. An iterator takes any number of pushes before `finish()`: a file can be read and pushed
block by block.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/beltmac.html#example-part): a selection of
the file.

## A 128-bit key {#key128}

```cpp
--8<-- "tests/algorithm_examples/beltmac.cpp:key128"
```

[Try it in Compiler Explorer](ce:beltmac/key128){ .md-button .try-it }

A 16-byte key, taken twice as the standard says: the tag of the 32-byte key of those bytes repeated.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/beltmac.html#example-key128).

## The empty input {#empty}

```cpp
--8<-- "tests/algorithm_examples/beltmac.cpp:empty"
```

[Try it in Compiler Explorer](ce:beltmac/empty){ .md-button .try-it }

A finished iterator with nothing pushed: the empty message is one padded block.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/beltmac.html#example-empty): the run without
a selection.
