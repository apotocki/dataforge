# GOST 28147-89 MAC

`dataforge/ciphers/gost89_mac.hpp`: the MAC of GOST 28147-89 (имитовставка), as gost-engine's gost-mac, over the
little-endian Magma quark without a mode and its S-box: `gost89_mac(magma_qrk<std::endian::little>{ key, ecb(), sbox },
size, meshing, iv)` - the tag of 1 to 8 bytes (4 by default), `key_meshing::cryptopro` to change the key after every
1024 bytes as gost-engine does (the default is none; Otok Hex meshes), the IV (zeros by default). Not the MAC of GOST R
34.13-2015: that is `cmac(magma(key), 4)`.

A MAC quark takes bytes (`int8`) and gives the tag when the iterator is finished; `| base16l` turns it into hex digits
in lower case (`base16u`: upper case), and without it the bytes themselves come out.

```cpp
--8<-- "tests/algorithm_examples/gost89mac.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/gost89mac.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [GOST 28147-89 MAC reference](https://apps.otok-dev.com/hex/algorithms/en/gost89mac.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## The tag of gost-engine {#engine}

```cpp
--8<-- "tests/algorithm_examples/gost89mac.cpp:engine"
```

[Try it in Compiler Explorer](ce:gost89mac/engine){ .md-button .try-it }

The bytes `7i + 3` and the key of the bytes `0x20` to `0x3f`: gost-engine's gost-mac gives the same tag.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/gost89mac.html#example-engine): the tag opens
there in a new tab, its 4 bytes `9B 3F D0 3B`.

## The tag of a part of a file {#part}

```cpp
--8<-- "tests/algorithm_examples/gost89mac.cpp:part"
```

[Try it in Compiler Explorer](ce:gost89mac/part){ .md-button .try-it }

Only the bytes pushed count. An iterator takes any number of pushes before `finish()`: a file can be read and pushed
block by block.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/gost89mac.html#example-part): a selection of
the file.

## An 8-byte tag {#tag8}

```cpp
--8<-- "tests/algorithm_examples/gost89mac.cpp:tag8"
```

[Try it in Compiler Explorer](ce:gost89mac/tag8){ .md-button .try-it }

The whole state: its first 4 bytes are the first example's tag.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/gost89mac.html#example-tag8).

## The S-box TC26 Z {#tc26z}

```cpp
--8<-- "tests/algorithm_examples/gost89mac.cpp:tc26z"
```

[Try it in Compiler Explorer](ce:gost89mac/tc26z){ .md-button .try-it }

`magma_default_sbox` is TC26 Z, the S-box of gost-engine's gost-mac-12.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/gost89mac.html#example-tc26z).

## An IV {#iv}

```cpp
--8<-- "tests/algorithm_examples/gost89mac.cpp:iv"
```

[Try it in Compiler Explorer](ce:gost89mac/iv){ .md-button .try-it }

The IV is the state before the first block: another tag.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/gost89mac.html#example-iv).

## The empty input {#empty}

```cpp
--8<-- "tests/algorithm_examples/gost89mac.cpp:empty"
```

[Try it in Compiler Explorer](ce:gost89mac/empty){ .md-button .try-it }

A finished iterator with nothing pushed: the tag is the IV, zeros, whatever the key - as gost-engine.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/gost89mac.html#example-empty): the run without
a selection.
