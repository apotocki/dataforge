# BELT-KRP

`dataforge/ciphers/belt.hpp`: belt-keyrep of STB 34.101.31-2020, Belarus's standard of the belt cipher (KRP in the
library Bee2): a new key from a strong one. It is a function, not a quark: `belt_krp(key, size, level, header)` returns a
`std::vector<unsigned char>`.

- `key` is 16, 24 or 32 bytes, and `size`, that of the new key, is one of these too and not more than the key's;
- `level`, 12 bytes, counts how many times the key was renewed, the lowest byte first;
- `header`, 16 bytes, names the new key: another header gives another key.

Wrong sizes throw `std::invalid_argument`. It is fast, so it is not for passwords.


```cpp
--8<-- "tests/algorithm_examples/beltkrp.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/beltkrp.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [BELT-KRP reference](https://apps.otok-dev.com/hex/algorithms/en/beltkrp.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## The example of the standard {#stb}

```cpp
--8<-- "tests/algorithm_examples/beltkrp.cpp:stb"
```

[Try it in Compiler Explorer](ce:beltkrp/stb){ .md-button .try-it }

The level is 12 bytes and the header 16.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/beltkrp.html#example-stb): the new key opens
there in a new tab.

## A shorter key {#key128}

```cpp
--8<-- "tests/algorithm_examples/beltkrp.cpp:key128"
```

[Try it in Compiler Explorer](ce:beltkrp/key128){ .md-button .try-it }

Not the first 16 bytes of the 32-byte one: the sizes take part in the computation.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/beltkrp.html#example-key128).

## The key as a part of a file {#part}

```cpp
--8<-- "tests/algorithm_examples/beltkrp.cpp:part"
```

[Try it in Compiler Explorer](ce:beltkrp/part){ .md-button .try-it }

Only the bytes given are the key.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/beltkrp.html#example-part): a selection of
the file.

## Renewing the new key {#next}

```cpp
--8<-- "tests/algorithm_examples/beltkrp.cpp:next"
```

[Try it in Compiler Explorer](ce:beltkrp/next){ .md-button .try-it }

The level grows by one with each renewal.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/beltkrp.html#example-next).

## A key for each purpose {#header}

```cpp
--8<-- "tests/algorithm_examples/beltkrp.cpp:header"
```

[Try it in Compiler Explorer](ce:beltkrp/header){ .md-button .try-it }

Another header gives a key that has nothing in common with this one.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/beltkrp.html#example-header), where the header
is typed as text.

## A 16-byte key {#short}

```cpp
--8<-- "tests/algorithm_examples/beltkrp.cpp:short"
```

[Try it in Compiler Explorer](ce:beltkrp/short){ .md-button .try-it }

A new key longer than the old one throws `std::invalid_argument`.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/beltkrp.html#example-short).
