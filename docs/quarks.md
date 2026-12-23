# Quarks

A **quark** is a fundamental building block of a transformation.  
A quark names a **representation** of data (32-bit integers, big-endian bytes, Base64 text,
AES-encrypted bytes, ...), and quarks are composed into pipelines that convert from one
representation to the next.

---

## Types of Quarks

### 1. Inline quarks
Predefined objects used directly:

```cpp
int8, int16, int32, int64   // integers of 8..64 bits (uint8_t .. uint64_t elements)
le, be                      // little-endian / big-endian bytes of the integers
base16u, base16l            // hexadecimal text, upper / lower case
base32, base64              // Base32, Base64 text (and base58, ascii85, z85, ...)
```

Example:

```cpp
int32 | le | base32   // 32-bit integers -> little-endian bytes -> Base32 text
```

---

### 2. Stateful quarks
Created by factory functions when parameters are required:

```cpp
aes(128, key, cbc(iv, padding_type::pkcs))   // AES-128-CBC with PKCS#7 padding
aes(128, key, gcm(iv, aad))                  // AES-128-GCM
deflated()                                   // deflate compression
```

`key`, `iv` and `aad` are byte ranges (`std::vector<unsigned char>`, `std::string`, ...); the
quark keeps a view of them, so they must live as long as the pipeline. See
[Encryption](features/encryption.md) for all the ciphers and modes.

---

## Composition

Quarks are chained with the `|` operator; `a | b` converts from representation `a` to
representation `b`:

```cpp
int16 | be | base16u
```

This means:  
1. Read 16-bit integers  
2. Lay each one out as two big-endian bytes  
3. Encode the bytes as hexadecimal text

So `{ 1, 2, 0xabcd }` becomes `"00010002ABCD"`; with `le` instead of `be` it is
`"01000200CDAB"`. The reverse chain `base16u | be | int16` decodes the text back into integers.

For a transformation whose result is again bytes (a cipher, a compressor), `q / int8` takes
the output of `q` as bytes, so that the chain can go on:

```cpp
int8 | aes(128, key, cbc(iv, padding_type::pkcs)) / int8 | base16l   // encrypt, then hex
base16l | int8 / aes(128, key, cbc(iv, padding_type::pkcs)) | int8   // un-hex, then decrypt
```

Without the `/ int8`, `aes(...) | base16l` does not compile. The text encodings are such
representations too, not bytes: `int8 | base16l / int8 | sha256` hashes the hex text.

More in [Pipelines](advanced/pipelines.md).

The bitwise operations of a hex editor (`basic/bitwise.hpp`) are such byte-to-byte quarks; the
output has the length of the input, and the reverse direction undoes the operation where it can:

```cpp
int8 | xor_key(key) / int8                                   // the key repeated
int8 | xor_key(key, xor_scheme::output_differential) / int8  // CyberChef's XOR schemes
int8 | add_key(key) / int8      // also and_key, or_key, sub_key, not_bits()
int8 | rol_bits(3) / int8       // each byte; also shl_bits, shr_bits, ror_bits
int8 | shl_bits(3, bit_scope::data) / int8                    // the whole data as one bit string
int8 / add_key(key) | int8      // the reverse: subtracts the key
int8 | bitwise_qrk{ op, key, amount, scope } / int8         // the operation chosen at run time
```

---

## Why "Quark"?

In physics, a quark is never found on its own: it exists only bound to other quarks.  
A DataForge quark is the same: alone it converts nothing. It names a representation of data,
and an operation appears between two neighbouring quarks: `int8 | base64` encodes,
`base64 | int8` decodes. In a longer pipeline a quark in the middle takes part in two
conversions, one with each neighbour.
