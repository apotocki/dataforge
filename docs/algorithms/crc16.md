# CRC-16

16-bit cyclic redundancy checks. A named variant is the parameter set of a standard: `crc16_type::ARC` (the default, CRC-16/ARC), `MODBUS` (Modbus RTU), `XMODEM`, `KERMIT`, `X_25` (HDLC), `USB`, `A` (ISO/IEC 14443 type A), `CCITT_FALSE` (what many programs call CRC-CCITT) and others.

The quark `crc(crc16_type::...)` takes bytes (`int8`) and gives one 16-bit value when the iterator is finished; `crc_custom_qrk<16>(polynomial, init, xor_out, reflect_in, reflect_out)` any other CRC of the width.

```cpp
--8<-- "tests/algorithm_examples/crc16.cpp:includes"
```

Each example below is a test of dataforge (`tests/algorithm_examples/crc16.cpp`), so it compiles and gives the result shown.

!!! example "The same examples in an app, without code"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [CRC-16 reference](https://apps.otok-dev.com/hex/algorithms/en/crc16.html) does these examples in the app, step by
    step: the same inputs, the same results, and lists every variant with its parameters. Each example
    here links to its counterpart there.

    </div>

## The check value {#check}

```cpp
--8<-- "tests/algorithm_examples/crc16.cpp:check"
```

[Try it in Compiler Explorer](ce:crc16/check){ .md-button .try-it }

The CRC of the 9 bytes `123456789`, the check value of the CRC catalogue: it tells which variant an implementation is.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/crc16.html#example-check): it shows the result as `0xBB3D`.

## The CRC of a Modbus RTU frame {#modbus}

```cpp
--8<-- "tests/algorithm_examples/crc16.cpp:modbus"
```

[Try it in Compiler Explorer](ce:crc16/modbus){ .md-button .try-it }

A Modbus RTU frame ends with the CRC-16/MODBUS of the bytes before it, low byte first: `C5 CD`. The CRC of the whole frame, the CRC included, is 0.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/crc16.html#example-modbus): a selection of the request's 6 bytes.

## A CRC that isn't in the list {#custom}

```cpp
--8<-- "tests/algorithm_examples/crc16.cpp:custom"
```

[Try it in Compiler Explorer](ce:crc16/custom){ .md-button .try-it }

`crc_custom_qrk<16>` takes the parameters of any CRC of this width: the polynomial, the initial value, the XOR value and whether the input and the result are reflected - here CRC-16/GSM of the catalogue.
[The same in the Otok Hex app](https://apps.otok-dev.com/hex/algorithms/en/crc16.html#example-custom): its Custom variant.
