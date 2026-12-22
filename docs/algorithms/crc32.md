# CRC-32

32-bit cyclic redundancy checks. A named variant is the parameter set of a standard: `crc32_type::DEFAULT` (CRC-32/ISO-HDLC: ZIP, gzip, PNG, Ethernet, zlib's `crc32()`), `C` (CRC-32C, Castagnoli: iSCSI, ext4, Btrfs), `BZIP2`, `MPEG2`, `POSIX` (`cksum`), `D`, `Q`, `JAMCRC`, `XFER`.

The quark `crc(crc32_type::...)` takes bytes (`int8`) and gives one 32-bit value when the iterator is finished; `crc_custom_qrk<32>(polynomial, init, xor_out, reflect_in, reflect_out)` any other CRC of the width. The named variants are computed by hardware where the CPU has the instructions (carry-less multiplication on x86 and AArch64, the CRC32 instructions of AArch64), else 8 bytes a step (slicing-by-8); a custom one goes byte by byte.

`crc32_update(crc, bytes)` is the default variant without an iterator, for data that come in parts: it takes the CRC of the data before (0 at the start) and returns that of all of them, as zlib's `crc32()`.

```cpp
--8<-- "tests/algorithm_examples/crc32.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/crc32.cpp`), so it compiles and gives the result shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [CRC-32 reference](https://apps.otok-dev.com/hex/algorithms/en/crc32.html) does these examples in the app, step by
    step: the same inputs, the same results, and lists every variant with its parameters. Each example
    here links to its counterpart there.

    </div>

## The check value {#check}

```cpp
--8<-- "tests/algorithm_examples/crc32.cpp:check"
```

[Try it in Compiler Explorer](ce:crc32/check){ .md-button .try-it }

The CRC of the 9 bytes `123456789`, the check value of the CRC catalogue: it tells which variant an implementation is.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/crc32.html#example-check): it shows the result as `0xCBF4 3926`.

## The CRC of a PNG chunk {#png}

```cpp
--8<-- "tests/algorithm_examples/crc32.cpp:png"
```

[Try it in Compiler Explorer](ce:crc32/png){ .md-button .try-it }

PNG stores the CRC of a chunk's type and data after them, most significant byte first; every PNG file ends with the chunk IEND: `00 00 00 00 49 45 4E 44 AE 42 60 82`.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/crc32.html#example-png): a selection of the type's 4 bytes.

## Another variant: CRC-32C {#crc32c}

```cpp
--8<-- "tests/algorithm_examples/crc32.cpp:crc32c"
```

[Try it in Compiler Explorer](ce:crc32/crc32c){ .md-button .try-it }

The same bytes, another polynomial: another CRC.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/crc32.html#example-crc32c): its Variant row.

## A CRC that isn't in the list {#custom}

```cpp
--8<-- "tests/algorithm_examples/crc32.cpp:custom"
```

[Try it in Compiler Explorer](ce:crc32/custom){ .md-button .try-it }

`crc_custom_qrk<32>` takes the parameters of any CRC of this width: the polynomial, the initial value, the XOR value and whether the input and the result are reflected - here CRC-32/AUTOSAR of the catalogue.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/crc32.html#example-custom): its Custom variant.
