# ZUC MAC

`dataforge/ciphers/zuc.hpp`: the MAC of ZUC, China's stream cipher (GM/T 0001-2012): `eia3(key, count, bearer,
direction)` - 3GPP's 128-EIA3 of LTE and 5G, a 4-byte tag, the IV made from the packet's COUNT, BEARER and DIRECTION;
`zuc_mac(key, iv)` - ZUC-128's MAC with a raw 16-byte IV, or ZUC-256's with a 32-byte key and a 25-byte IV (or GmSSL's
23 bytes), `zuc_mac(key, iv, 8)` or `16` for its longer tags. The message is whole bytes.

A MAC quark takes bytes (`int8`) and gives the tag when the iterator is finished; `| base16l` turns it into hex digits
in lower case (`base16u`: upper case), and without it the bytes themselves come out.

```cpp
--8<-- "tests/algorithm_examples/zucmac.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/zucmac.cpp`), so it compiles and gives the result
shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [ZUC MAC reference](https://apps.otok-dev.com/hex/algorithms/en/zucmac.html) does these
    examples in the app, step by step: the same inputs, the same results. Each example here links to its
    counterpart there.

    </div>


## 128-EIA3 {#eia3}

```cpp
--8<-- "tests/algorithm_examples/zucmac.cpp:eia3"
```

[Try it in Compiler Explorer](ce:zucmac/eia3){ .md-button .try-it }

The key, COUNT, BEARER and DIRECTION of 3GPP's second test set over a sentence of whole bytes.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/zucmac.html#example-eia3): the tag opens
there in a new tab, its 4 bytes `7D B0 48 C7`.

## The tag of a part of a file {#part}

```cpp
--8<-- "tests/algorithm_examples/zucmac.cpp:part"
```

[Try it in Compiler Explorer](ce:zucmac/part){ .md-button .try-it }

Only the bytes pushed count. An iterator takes any number of pushes before `finish()`: a file can be read and pushed
block by block.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/zucmac.html#example-part): a selection of
the file.

## ZUC-128 with the IV of EIA3 {#rawiv}

```cpp
--8<-- "tests/algorithm_examples/zucmac.cpp:rawiv"
```

[Try it in Compiler Explorer](ce:zucmac/rawiv){ .md-button .try-it }

The first example's tag: EIA3 is ZUC-128's MAC with the IV made of COUNT, BEARER and DIRECTION.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/zucmac.html#example-rawiv).

## ZUC-256 {#zuc256}

```cpp
--8<-- "tests/algorithm_examples/zucmac.cpp:zuc256"
```

[Try it in Compiler Explorer](ce:zucmac/zuc256){ .md-button .try-it }

The first MAC example of the ZUC-256 paper: 400 zero bits, the zero key and IV.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/zucmac.html#example-zuc256).

## A 16-byte tag of ZUC-256 {#zuc256tag16}

```cpp
--8<-- "tests/algorithm_examples/zucmac.cpp:zuc256tag16"
```

[Try it in Compiler Explorer](ce:zucmac/zuc256tag16){ .md-button .try-it }

The same paper's 128-bit tag: not the start of the 4-byte one.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/zucmac.html#example-zuc256tag16).

## The empty input {#empty}

```cpp
--8<-- "tests/algorithm_examples/zucmac.cpp:empty"
```

[Try it in Compiler Explorer](ce:zucmac/empty){ .md-button .try-it }

A finished iterator with nothing pushed: the tag still depends on the key and the packet's numbers.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/zucmac.html#example-empty): the run without
a selection.
