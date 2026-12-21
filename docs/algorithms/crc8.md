# CRC-8

8-bit cyclic redundancy checks: the remainder of the data, read as a binary polynomial, divided by the generator polynomial. A named variant is the parameter set of a standard: `crc8_type::DEFAULT` (CRC-8/SMBUS, the packet error code of SMBus), `MAXIM` (1-Wire ROM codes), `ITU` (ATM cell headers), `CDMA2000`, `DARC`, `DVB_S2`, `EBU`, `I_CODE`, `ROHC`, `WCDMA`.

The quark `crc(crc8_type::...)` takes bytes (`int8`) and gives one 8-bit value when the iterator is finished; `crc_custom_qrk<8>(polynomial, init, xor_out, reflect_in, reflect_out)` any other CRC of the width.

```cpp
--8<-- "tests/algorithm_examples/crc8.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/crc8.cpp`), so it compiles and gives the result shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [CRC-8 reference](https://apps.otok-dev.com/hex/algorithms/en/crc8.html) does these examples in the app, step by
    step: the same inputs, the same results, and lists every variant with its parameters. Each example
    here links to its counterpart there.

    </div>

## The check value {#check}

```cpp
--8<-- "tests/algorithm_examples/crc8.cpp:check"
```

[Try it in Compiler Explorer](ce:crc8/check){ .md-button .try-it }

The CRC of the 9 bytes `123456789`, the check value of the CRC catalogue: it tells which variant an implementation is.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/crc8.html#example-check): it shows the result as `0xF4`.

## The ROM code of a 1-Wire device {#onewire}

```cpp
--8<-- "tests/algorithm_examples/crc8.cpp:onewire"
```

[Try it in Compiler Explorer](ce:crc8/onewire){ .md-button .try-it }

The last byte of a 1-Wire ROM code is the CRC-8/MAXIM of its first 7 bytes, the family code and the 48-bit serial number; the CRC of all 8 bytes is 0.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/crc8.html#example-onewire): a selection of the code's first 7 bytes.

## A CRC that isn't in the list {#custom}

```cpp
--8<-- "tests/algorithm_examples/crc8.cpp:custom"
```

[Try it in Compiler Explorer](ce:crc8/custom){ .md-button .try-it }

`crc_custom_qrk<8>` takes the parameters of any CRC of this width: the polynomial, the initial value, the XOR value and whether the input and the result are reflected - here CRC-8/AUTOSAR of the catalogue.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/crc8.html#example-custom): its Custom variant.
