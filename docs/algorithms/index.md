# Algorithms

A page per algorithm: what its quark takes and gives, and examples that are dataforge's tests
(`tests/algorithm_examples/`), so they always compile and give the results shown.

!!! example "The same algorithms in an app"
    <div class="otok-hex-link" markdown>

    ![Otok Hex](../assets/otok-hex.svg){ width="56" height="56" }

    [Otok Hex](https://apps.otok-dev.com/hex/), a hex editor for iPhone, iPad and Android, runs dataforge's algorithms
    on a file's bytes. Its [algorithm reference](https://apps.otok-dev.com/hex/algorithms/en/index.html) shows the
    same examples done in the app - the same inputs and results -, and the groups here are its groups.

    </div>

## Checksums & CRCs

- [Adler-32](adler32.md) - a 32-bit checksum, zlib streams and PNG images.
- [BSD checksum](bsd.md) - the 16-bit checksum of the Unix `sum` command.
- [CRC-8](crc8.md) - SMBus, 1-Wire, ATM and other 8-bit CRCs.
- [CRC-16](crc16.md) - Modbus, XMODEM, X.25, USB and other 16-bit CRCs.
- [CRC-32](crc32.md) - ZIP, gzip, PNG, Ethernet; CRC-32C and the other 32-bit CRCs.
- [CRC-64](crc64.md) - ECMA-182, XZ and the other 64-bit CRCs.

## Hashes

- [AEGISMAC](aegismac.md) - the MACs of AEGIS, the fast ciphers of AES rounds (RFC 10032): a 32 or 16-byte tag.
- [Argon2](argon2.md) - a memory-hard key from a password, RFC 9106: Argon2id, Argon2i, Argon2d.
- [Ascon](ascon.md) - Ascon-Hash256, Ascon-XOF128 and Ascon-CXOF128 of NIST SP 800-232, for small devices.
- [bcrypt](bcrypt.md) - the password hash of OpenBSD, `$2b$...`: hash, verify, parse.
- [BELT-MAC](beltmac.md) - the MAC of belt, Belarus's block cipher (STB 34.101.31-2020): an 8-byte tag.
- [BELT-KRP](beltkrp.md) - a new key from a strong one with belt (belt-keyrep of STB 34.101.31-2020).
- [BLAKE, BLAKE2](blake.md) - the SHA-3 finalist and its successor of RFC 7693 (BLAKE2s, BLAKE2b, BLAKE2sp; keyed: a MAC).
- [BLAKE3](blake3.md) - the parallel hash of any length, keyed hash and key derivation.
- [CMAC](cmac.md) - the MAC of a block cipher (RFC 4493, NIST SP 800-38B): AES-CMAC of LTE, 5G, Bluetooth; the MAC of GOST R 34.13-2015.
- [EVP_BytesToKey](evpbytestokey.md) - the key and IV of `openssl enc` without `-pbkdf2`: files that begin with `Salted__`.
- [GMAC](gmac.md) - the GCM tag of data that is not encrypted (NIST SP 800-38D): AES-GMAC of IPsec, MACsec.
- [GOST 28147-89 MAC](gost89mac.md) - the MAC of GOST 28147-89 (имитовставка), as gost-engine's gost-mac.
- [GOST R 34.11-94](gost94.md) - the 32-byte hash of GOST R 34.11-94 (RFC 5831), with the test or the CryptoPro S-boxes.
- [HKDF](hkdf.md) - keys from a strong secret, RFC 5869: extract and expand with HMAC.
- [HMAC](hmac.md) - the MAC of RFC 2104 over any hash: HMAC-SHA256 of JWT, API signatures, TLS 1.2.
- [KMAC](kmac.md) - the MAC of SHA-3 (NIST SP 800-185): KMAC128, KMAC256 and their XOFs, a customization string.
- [Kupyna](kupyna.md) - the hash of DSTU 7564:2014, Ukraine's standard: 256, 384, 512 bits and any size between.
- [MD2, MD4, MD5](md.md) - the 16-byte hashes of RFC 1319-1321, broken; MD5 still checks downloads.
- [MD6](md6.md) - the tree hash of Rivest's team, a SHA-3 candidate: 1 to 512 bits, keyed (a MAC), rounds, the sequential mode.
- [PBKDF2](pbkdf2.md) - a key from a password, RFC 8018: HMAC repeated many thousand times.
- [Poly1305](poly1305.md) - the one-time authenticator of RFC 8439: the MAC of ChaCha20-Poly1305, NaCl and libsodium.
- [RIPEMD](ripemd.md) - RIPEMD-160 of ISO/IEC 10118-3 (Bitcoin addresses), RIPEMD-128, -256 and -320.
- [scrypt](scrypt.md) - a memory-hard key from a password, RFC 7914.
- [SHA-1](sha1.md) - the 20-byte hash of FIPS 180, broken; for comparing with published hashes.
- [SHA-2](sha2.md) - SHA-224, SHA-256, SHA-384, SHA-512 and SHA-512/224, /256 of FIPS 180-4.
- [SHA-3](sha3.md) - SHA3-224, SHA3-256, SHA3-384 and SHA3-512 of FIPS 202 (Keccak).
- [SHAKE](shake.md) - SHAKE128 and SHAKE256 of FIPS 202, the outputs of any length (Ed448, ML-KEM, ML-DSA).
- [SipHash](siphash.md) - the keyed hash of short inputs against hash flooding: the hash tables of Python, Rust, Ruby.
- [Skein](skein.md) - the SHA-3 finalist built on Threefish: Skein-256, -512, -1024, any output size, Skein-MAC.
- [SM3](sm3.md) - the 32-byte hash of GB/T 32905-2016 and ISO/IEC 10118-3, China's standard (SM2, TLS, TPM).
- [Streebog](streebog.md) - the 32- and 64-byte hashes of GOST R 34.11-2012 (RFC 6986), Russia's standard.
- [Tiger](tiger.md) - Tiger/192 of Anderson and Biham (Tiger Tree Hash), its shorter sizes, 4 passes, Tiger2.
- [Whirlpool](whirlpool.md) - the 64-byte hash of ISO/IEC 10118-3, built on an AES-like cipher.
- [ZUC MAC](zucmac.md) - the MAC of ZUC, China's stream cipher: 128-EIA3 of LTE and 5G, ZUC-256's tags.

## Encoders

- [Base16](base16.md) - hex, two digits a byte (RFC 4648), upper or lower case.
- [Base32](base32.md) - RFC 4648's two alphabets, Crockford's and z-base-32: 5 bytes as 8 digits.
- [Base58](base58.md) - Bitcoin's, Flickr's, GMP's and Ripple's alphabets, with a checksum (Base58Check) or without.
- [Base64](base64.md) - RFC 4648, 3 bytes as 4 digits, padded.
- [Ascii85](ascii85.md) - Adobe's, 4 bytes as 5 digits, `z` for zeros, with btoa's `y` or without.
- [Z85](z85.md) - ZeroMQ's, 4 bytes as 5 digits without quotes and backslashes.

## Converters

- [Text Encoding Converter](textencoding.md) - a text from one encoding to another with ICU, what can't be converted escaped.

## Bitwise Operations

- [Bitwise Operations](bitwise.md) - AND, OR, ADD, SUB with a repeated key, NOT, shifts and rotations of each byte or of the whole data.

## Compression

- [Deflate](deflate.md) - DEFLATE (RFC 1951) and gzip (RFC 1952), the data of ZIP, PNG and PDF too.
- [BZIP2](bzip2.md) - the `.bz2` format, the Burrows-Wheeler transform.
- [LZMA](lzma.md) - the `.xz` format (LZMA2) and the older `.lzma`.
- [LZ4](lz4.md) - the `.lz4` files, LZ4 Frame: compression made for speed.
- [Zstandard](zstd.md) - RFC 8878, the `.zst` files: levels up to 22, checksums, dictionaries.

## Encryption

- [AES](aes.md) - FIPS 197 with all the usual modes: CBC, CTR, GCM, XTS, key wrap and more.
- [ARIA](aria.md) - South Korea's standard block cipher (RFC 5794), 16, 24 or 32-byte keys.
- [Camellia](camellia.md) - the block cipher of NTT and Mitsubishi Electric (RFC 3713), 16, 24 or 32-byte keys.
- [SEED](seed.md) - a Korean block cipher of 1998 (RFC 4269), 16-byte keys.
- [SM4](sm4.md) - China's standard block cipher (GB/T 32907-2016), 16-byte keys; SM4-GCM of TLS 1.3.
- [Twofish](twofish.md) - Bruce Schneier's block cipher, a finalist of the AES competition, keys up to 32 bytes.
- [Serpent](serpent.md) - the block cipher that came second in the AES competition, keys up to 32 bytes.
- [LEA](lea.md) - a light Korean block cipher (ISO/IEC 29192-2), 16, 24 or 32-byte keys.
- [Blowfish](blowfish.md) - Bruce Schneier's cipher of 1993, keys up to 56 bytes, mcrypt's `blowfish-compat` too.
- [CAST5](cast5.md) - CAST-128 (RFC 2144), the cipher of older PGP files, keys of 5 to 16 bytes.
- [DES](des.md) - the US standard of 1977 (FIPS 46-3), 8-byte keys, only for old data.
- [3DES](tripledes.md) - Triple DES (NIST SP 800-67), 24-byte keys, EDE and EEE.
- [DESX](desx.md) - DES with two more keys XORed in, 24-byte keys as OpenSSL's `desx-cbc`.
- [IDEA](idea.md) - the cipher of the first PGP versions (1991), 16-byte keys.
- [RC2](rc2.md) - RFC 2268, the cipher of old S/MIME mail and PKCS #12 files, keys up to 128 bytes.
- [RC4](rc4.md) - the old stream cipher, dropping of the first bytes too, only for old data.
- [RC5](rc5.md) - Ron Rivest's cipher of 1994, words of 16, 32 or 64 bits, any number of rounds.
- [RC6](rc6.md) - the AES finalist made from RC5, words of 16, 32 or 64 bits.
- [TEA and XTEA](tea.md) - the tiny ciphers of Wheeler and Needham, 16-byte keys, any number of cycles.
- [SKIPJACK](skipjack.md) - the cipher of the NSA's Clipper chip, 10-byte keys.
- [HIGHT](hight.md) - the Korean light block cipher, for Korean devices' data.
- [NOEKEON](noekeon.md) - a very small block cipher, with the indirect key as in Botan.
- [MARS](mars.md) - IBM's finalist of the AES competition.
- [SAFER](safer.md) - the byte-wise block ciphers of James Massey, only for old data.
- [SHACAL-2](shacal2.md) - the inner part of SHA-256 as a block cipher.
- [SIMON](simon.md) - the light block ciphers of the NSA for hardware.
- [SPECK](speck.md) - the light block ciphers of the NSA for software.
- [THREEFISH](threefish.md) - the tweakable block cipher inside Skein.
- [ChaCha20](chacha20.md) - the stream cipher of TLS 1.3, SSH and WireGuard (RFC 8439), with Poly1305 and as XChaCha20 too.
- [Salsa20](salsa20.md) - Daniel J. Bernstein's stream cipher of KeePass and NaCl, with XSalsa20.
- [HC-128 and HC-256](hc.md) - Hongjun Wu's stream ciphers, HC-128 of eSTREAM and HC-256.
- [Rabbit](rabbit.md) - the fast stream cipher of RFC 4503, with or without an IV.
- [SOSEMANUK](sosemanuk.md) - a stream cipher of eSTREAM made of parts of Serpent and SNOW 2.0.
- [ZUC](zuc.md) - China's stream cipher, ZUC-256 and the 128-EEA3 of LTE and 5G too.
- [XOR](xor.md) - XOR with a repeated key, with the schemes of CyberChef; no protection.
- [AEGIS](aegis.md) - very fast authenticated encryption made of the rounds of AES (RFC 10032).
- [Ascon-AEAD128](asconaead.md) - NIST's authenticated encryption for small devices (SP 800-232).
- [Belt](belt.md) - the block cipher of Belarus (STB 34.101.31-2020), with DWP, CHE, WBL, KWP, SDE, BDE and FMT.
- [Fernet](fernet.md) - the encrypted text tokens of Python's library cryptography.
- [Kalyna](kalyna.md) - the block cipher of Ukraine (DSTU 7624:2014), with blocks up to 512 bits.
- [Kuznyechik](kuznyechik.md) - the block cipher of Russia (GOST 34.12-2018, RFC 7801), with MGM and CTR-ACPKM.
- [Magma and GOST 28147-89](magma.md) - the Soviet block cipher GOST 28147-89, now Magma (RFC 8891), in both forms.

## Public-Key Cryptography

- [Key files (PEM, DER)](keys.md) - PEM and DER files of private and public keys: reading, writing, converting, passwords.
- [Signatures](signature.md) - signing and checking: Ed25519, ECDSA, ML-DSA, RSA and others.
- [Public-key encryption](pubkeyenc.md) - X25519 boxes of libsodium, RSA-OAEP, SM2 and SM9.
- [Key agreement](keyagreement.md) - X25519, ECDH, Diffie-Hellman, GOST VKO, the SM2 and SM9 exchanges.
- [Key encapsulation (KEM)](kem.md) - ML-KEM, X-Wing, RSA-KEM and others: a secret for the owner of a key.
