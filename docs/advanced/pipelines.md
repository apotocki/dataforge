# Advanced Pipelines

Pipelines in DataForge can become arbitrarily complex: encoding, compression and encryption
mix in one chain, and the same chain works with the push and the pull iterators.

All the examples below use

```cpp
#include "dataforge/quark_push_iterator.hpp"
#include "dataforge/quark_pull_iterator.hpp"
#include "dataforge/base_xx/base64.hpp"
#include "dataforge/base_xx/base16.hpp"
#include "dataforge/compression/deflate.hpp"
#include "dataforge/ciphers/aes.hpp"
#include "dataforge/ciphers/chacha.hpp"

using namespace dataforge;
```

---

## Reading a chain

A quark is a *representation* of the data. `a | b` converts from representation `a` to
representation `b`:

- `int8 | base64` encodes bytes as Base64; `base64 | int8` decodes it;
- `int8 | deflated()` compresses; `deflated() | int8` decompresses.

So `int8 | deflated() | int8` compresses and decompresses again. To keep the compressed (or
encrypted) bytes and go on with them, use a compound quark `q / int8`: "into `q`, and then
take the result as bytes":

```cpp
int8 | deflated() / int8 | base64                      // compress, then encode the compressed bytes
int8 | aes(128, key, cbc(iv)) / int8 | base64          // encrypt, then encode the ciphertext
base64 | int8 / aes(128, key, cbc(iv)) | int8          // decode, decrypt
```

The `/ int8` cannot be left out before another quark: `deflated() | base64` does not compile,
because it reads as "from the compressed representation into Base64" and there is no such
conversion. The text encodings (`base16l`, `base64`, ...) are representations of their own too,
not bytes: to take the encoded text as bytes, say so the same way:

```cpp
int8 | base64 / int8 | sha256 | base16l                // the SHA-256 of the Base64 text
int8 | base16l / int8 | grouped_chars(2, ...)          // the hex text in groups
```

The hashes are compounds already (`sha256` is `sha256_qrk / int8`): a digest is bytes, there is
no reverse direction.

---

## Compression + encoding

```cpp
std::string_view text = "hello world, hello world, hello world";

std::string packed;
(quark_push_iterator{ int8 | deflated() / int8 | base64, std::back_inserter(packed) } << text).finish();
// packed == "y0jNyclXKM8vyknRUcjAwQEA"

std::string unpacked;
(quark_push_iterator{ base64 | int8 | inflated(), std::back_inserter(unpacked) } << packed).finish();
// unpacked == text
```

`finish()` flushes what the quarks still hold: the end of the deflate stream and the Base64
padding.

---

## Compression + encryption + encoding

```cpp
std::vector<unsigned char> key(16, 0x42), iv(16, 0x24);   // use real keys and a fresh IV

std::string sealed;
(quark_push_iterator{ int8 | deflated() / int8 | aes(128, key, cbc(iv, padding_type::pkcs)) / int8 | base64,
    std::back_inserter(sealed) } << text).finish();

std::string opened;
(quark_push_iterator{ base64 | int8 / aes(128, key, cbc(iv, padding_type::pkcs)) | int8 | inflated(),
    std::back_inserter(opened) } << sealed).finish();
// opened == text
```

Note the `int8` between the cipher and `inflated()`: without it the decrypted bytes are taken
as already decompressed.

---

## Authenticated encryption, pull model

The pull iterator produces the output span by span as it reads the input:

```cpp
std::vector<unsigned char> key(32, 0x11), nonce(12, 0x01);  // a new nonce for every message
std::string aad = "header";

std::string hex;   // ciphertext || 16-byte tag, as hex
(quark_push_iterator{ int8 | chacha20_poly1305(key, nonce, aad) / int8 | base16l, std::back_inserter(hex) }
    << text).finish();

std::string plain;
quark_pull_iterator it{ base16l | int8 / chacha20_poly1305(key, nonce, aad) | int8, hex };
for (auto sp = *it; !sp.empty(); sp = *++it) {
    plain.append(sp.begin(), sp.end());
}
// plain == text; a modified hex string throws "authentication failed" at the end
```

Decrypted data that the loop has seen before the end is not authenticated yet; see
[Encryption](../features/encryption.md#authenticated-encryption-aead).

---

## More

- [Encryption](../features/encryption.md): ciphers, modes, AEAD, stream ciphers, MACs.
- The tests in `tests/` cover every algorithm and many pipeline combinations.
