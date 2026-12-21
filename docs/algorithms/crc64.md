# CRC-64

64-bit cyclic redundancy checks. A named variant is the parameter set of a standard: `crc64_type::DEFAULT` (CRC-64/ECMA-182), `XZ` (the check of .xz files), `WE`.

The quark `crc(crc64_type::...)` takes bytes (`int8`) and gives one 64-bit value when the iterator is finished; `crc_custom_qrk<64>(polynomial, init, xor_out, reflect_in, reflect_out)` any other CRC of the width.

```cpp
--8<-- "tests/algorithm_examples/crc64.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/crc64.cpp`), so it compiles and gives the result shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [CRC-64 reference](https://apps.otok-dev.com/hex/algorithms/en/crc64.html) does these examples in the app, step by
    step: the same inputs, the same results, and lists every variant with its parameters. Each example
    here links to its counterpart there.

    </div>

## The check value {#check}

```cpp
--8<-- "tests/algorithm_examples/crc64.cpp:check"
```

[Try it in Compiler Explorer](ce:crc64/check){ .md-button .try-it }

The CRC of the 9 bytes `123456789`, the check value of the CRC catalogue: it tells which variant an implementation is.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/crc64.html#example-check): it shows the result as `0x6C40 DF5F 0B49 7347`.

## Another variant: CRC-64/XZ {#xz}

```cpp
--8<-- "tests/algorithm_examples/crc64.cpp:xz"
```

[Try it in Compiler Explorer](ce:crc64/xz){ .md-button .try-it }

The CRC an .xz file stores of its uncompressed data by default.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/crc64.html#example-xz): its Variant row.

## A CRC that isn't in the list {#custom}

```cpp
--8<-- "tests/algorithm_examples/crc64.cpp:custom"
```

[Try it in Compiler Explorer](ce:crc64/custom){ .md-button .try-it }

`crc_custom_qrk<64>` takes the parameters of any CRC of this width: the polynomial, the initial value, the XOR value and whether the input and the result are reflected - here CRC-64/GO-ISO of the catalogue.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/crc64.html#example-custom): its Custom variant.
