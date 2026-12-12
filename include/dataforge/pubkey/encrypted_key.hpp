/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// The encrypted private keys of PKCS#8 (EncryptedPrivateKeyInfo, RFC 5958) with PBES2 (RFC 8018):
// the key from a password by PBKDF2 (HMAC with SHA-1, SHA-224, SHA-256, SHA-384, SHA-512) or scrypt
// (RFC 7914), AES-128/192/256-CBC with PKCS#7 padding. "ENCRYPTED PRIVATE KEY" in PEM, as OpenSSL 3
// writes it (openssl pkcs8 -topk8 -v2 aes-256-cbc, -scrypt).
//
//     std::string pem = private_key_to_pem(ec_p256, priv, "password"sv);       // PBKDF2-HMAC-SHA256, AES-256-CBC
//     auto priv = private_key_from_pem(ec_p256, pem, "password"sv);            // also takes a PEM without encryption
//     auto der = encrypt_private_key(pkcs8_der, "password"sv, { .kdf = pbes2_kdf::scrypt });
//     auto pkcs8 = decrypt_private_key(der, "password"sv);                     // -> read_private_key, ...
//
// The salt (16 bytes) and the IV come from pubkey_random (the system generator unless given). A wrong
// password throws std::invalid_argument ("wrong password or damaged data"); so do unknown schemes
// (PBES1, the GOST schemes) and broken structures. The work of a file read is that of its parameters:
// pbes2_limits caps the PBKDF2 iterations and the scrypt memory before the derivation starts.

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "keys.hpp"
#include "../ciphers/aes.hpp"
#include "../hashes/kdf.hpp"
#include "../hashes/scrypt.hpp"
#include "../hashes/sha1.hpp"
#include "../hashes/sha2.hpp"

namespace dataforge {

enum class pbes2_kdf { pbkdf2, scrypt };
enum class pbes2_prf { hmac_sha1, hmac_sha224, hmac_sha256, hmac_sha384, hmac_sha512 };
enum class pbes2_cipher { aes128_cbc, aes192_cbc, aes256_cbc };

struct pbes2_options
{
    pbes2_kdf kdf = pbes2_kdf::pbkdf2;
    uint_least64_t iterations = 600000;     // PBKDF2 (OWASP 2023 for HMAC-SHA256)
    pbes2_prf prf = pbes2_prf::hmac_sha256; // PBKDF2
    uint_least64_t scrypt_n = 1 << 17;      // scrypt: N, r, p (RFC 7914; OWASP: 2^17, 8, 1)
    uint_least32_t scrypt_r = 8;
    uint_least32_t scrypt_p = 1;
    pbes2_cipher cipher = pbes2_cipher::aes256_cbc;
    pubkey_random rng = {};
};

// what a file read may ask: the PBKDF2 iterations, the memory of scrypt (128 r N bytes)
struct pbes2_limits
{
    uint_least64_t max_iterations = 10000000;
    uint_least64_t max_scrypt_memory = uint_least64_t{ 1 } << 30;
};

namespace pbes2_detail {

using keys_detail::bytes;
using keys_detail::cspan;
using keys_detail::same;
using keys_detail::append;
using der_detail::der_octets;
using der_detail::der_oid;
using der_detail::der_reader;
using der_detail::der_sequence;

inline constexpr const char* oid_pbes2 = "1.2.840.113549.1.5.13";
inline constexpr const char* oid_pbkdf2 = "1.2.840.113549.1.5.12";
inline constexpr const char* oid_scrypt = "1.3.6.1.4.1.11591.4.11";
inline constexpr const char* prf_oids[] = { "1.2.840.113549.2.7", "1.2.840.113549.2.8", "1.2.840.113549.2.9",
    "1.2.840.113549.2.10", "1.2.840.113549.2.11" };
inline constexpr const char* cipher_oids[] = { "2.16.840.1.101.3.4.1.2", "2.16.840.1.101.3.4.1.22", "2.16.840.1.101.3.4.1.42" };

[[noreturn]] inline void fail(std::string const& what)
{
    throw std::invalid_argument("encrypted key: " + what);
}

inline size_t key_size(pbes2_cipher c) noexcept { return 16 + 8 * static_cast<size_t>(c); }

inline void der_uint(bytes& o, uint_least64_t v)
{
    unsigned char b[8];
    for (int i = 7; i >= 0; --i, v >>= 8) b[i] = static_cast<unsigned char>(v);
    der_detail::der_integer(o, b, 8);
}

inline bool read_uint(der_reader& r, uint_least64_t& v) noexcept
{
    unsigned char b[8];
    if (!r.integer(b, 8)) return false;
    v = 0;
    for (unsigned char x : b) v = (v << 8) | x;
    return true;
}

inline bytes derive(pbes2_options const& o, cspan password, cspan salt, size_t size)
{
    if (o.kdf == pbes2_kdf::scrypt) return dataforge::scrypt(password, salt, o.scrypt_n, o.scrypt_r, o.scrypt_p, size);
    switch (o.prf) {
    case pbes2_prf::hmac_sha1: return pbkdf2(sha1, password, salt, o.iterations, size);
    case pbes2_prf::hmac_sha224: return pbkdf2(sha224, password, salt, o.iterations, size);
    case pbes2_prf::hmac_sha256: return pbkdf2(sha256, password, salt, o.iterations, size);
    case pbes2_prf::hmac_sha384: return pbkdf2(sha384, password, salt, o.iterations, size);
    case pbes2_prf::hmac_sha512: return pbkdf2(sha512, password, salt, o.iterations, size);
    }
    fail("unknown PRF");
}

inline bytes aes_cbc(bool encrypt, cspan key, cspan iv, cspan data)
{
    bytes out;
    if (encrypt) (quark_push_iterator{ int8 | aes(128, key, cbc(iv, padding_type::pkcs)) / int8, std::back_inserter(out) } << data).finish();
    else (quark_push_iterator{ int8 / aes(128, key, cbc(iv, padding_type::pkcs)) | int8, std::back_inserter(out) } << data).finish();
    return out;
}

// AlgorithmIdentifier of PBES2
inline bytes algorithm(pbes2_options const& o, cspan salt, cspan iv)
{
    bytes kdf_params;
    der_octets(kdf_params, salt.data(), salt.size());
    bytes kdf = der_oid(o.kdf == pbes2_kdf::scrypt ? oid_scrypt : oid_pbkdf2);
    if (o.kdf == pbes2_kdf::scrypt) {
        der_uint(kdf_params, o.scrypt_n);
        der_uint(kdf_params, o.scrypt_r);
        der_uint(kdf_params, o.scrypt_p);
    } else {
        der_uint(kdf_params, o.iterations);
        if (o.prf != pbes2_prf::hmac_sha1) { // the default is omitted
            bytes prf = der_oid(prf_oids[static_cast<int>(o.prf)]);
            prf.push_back(0x05);
            prf.push_back(0x00);
            append(kdf_params, der_sequence(prf));
        }
    }
    append(kdf, der_sequence(kdf_params));
    bytes enc = der_oid(cipher_oids[static_cast<int>(o.cipher)]);
    der_octets(enc, iv.data(), iv.size());
    bytes params = der_sequence(kdf);
    append(params, der_sequence(enc));
    bytes alg = der_oid(oid_pbes2);
    append(alg, der_sequence(params));
    return der_sequence(alg);
}

// the parameters of PBES2 read into the options; the salt and the IV
inline void read_algorithm(cspan der_alg_params, pbes2_options& o, cspan& salt, cspan& iv, pbes2_limits const& limits)
{
    der_reader outer{ der_alg_params };
    cspan params, kdf_seq, enc_seq, c, oid, kdf_params, kdf_oid;
    if (!outer.next(0x30, params) || !outer.empty()) fail("wrong PBES2 parameters");
    der_reader r{ params };
    if (!r.next(0x30, kdf_seq) || !r.next(0x30, enc_seq) || !r.empty()) fail("wrong PBES2 parameters");

    der_reader k{ kdf_seq };
    if (!k.next(0x06, c, kdf_oid) || !k.next(0x30, kdf_params) || !k.empty()) fail("wrong key derivation parameters");
    der_reader kp{ kdf_params };
    if (!kp.next(0x04, salt)) fail("wrong key derivation parameters");
    uint_least64_t key_length = 0;
    if (same(kdf_oid, der_oid(oid_pbkdf2))) {
        o.kdf = pbes2_kdf::pbkdf2;
        if (!read_uint(kp, o.iterations) || o.iterations == 0) fail("wrong PBKDF2 parameters");
        if (kp.peek() == 0x02 && !read_uint(kp, key_length)) fail("wrong PBKDF2 parameters");
        o.prf = pbes2_prf::hmac_sha1;
        if (kp.peek() == 0x30) {
            cspan prf_seq, prf_oid;
            const bool ok = kp.next(0x30, prf_seq);
            der_reader pr{ prf_seq };
            if (!ok || !pr.next(0x06, c, prf_oid)) fail("wrong PBKDF2 parameters");
            if (pr.peek() == 0x05 && (!pr.next(0x05, c) || !c.empty())) fail("wrong PBKDF2 parameters");
            if (!pr.empty()) fail("wrong PBKDF2 parameters");
            bool found = false;
            for (int i = 0; i < 5 && !found; ++i) {
                if (same(prf_oid, der_oid(prf_oids[i]))) {
                    o.prf = static_cast<pbes2_prf>(i);
                    found = true;
                }
            }
            if (!found) fail("an unsupported PRF of PBKDF2");
        }
        if (o.iterations > limits.max_iterations) fail("more PBKDF2 iterations than pbes2_limits allows");
    } else if (same(kdf_oid, der_oid(oid_scrypt))) {
        o.kdf = pbes2_kdf::scrypt;
        uint_least64_t r_ = 0, p_ = 0;
        if (!read_uint(kp, o.scrypt_n) || !read_uint(kp, r_) || !read_uint(kp, p_) || r_ == 0 || p_ == 0 ||
            r_ > UINT32_MAX || p_ > UINT32_MAX) fail("wrong scrypt parameters");
        if (kp.peek() == 0x02 && !read_uint(kp, key_length)) fail("wrong scrypt parameters");
        o.scrypt_r = static_cast<uint_least32_t>(r_);
        o.scrypt_p = static_cast<uint_least32_t>(p_);
        if (o.scrypt_n > limits.max_scrypt_memory / 128 / r_) fail("more scrypt memory than pbes2_limits allows");
    } else {
        fail("an unsupported key derivation (PBKDF2 or scrypt expected)");
    }
    if (!kp.empty()) fail("wrong key derivation parameters");

    der_reader e{ enc_seq };
    if (!e.next(0x06, c, oid) || !e.next(0x04, iv) || !e.empty() || iv.size() != 16) fail("wrong encryption scheme parameters");
    bool found = false;
    for (int i = 0; i < 3 && !found; ++i) {
        if (same(oid, der_oid(cipher_oids[i]))) {
            o.cipher = static_cast<pbes2_cipher>(i);
            found = true;
        }
    }
    if (!found) fail("an unsupported encryption scheme (AES-CBC expected)");
    if (key_length && key_length != key_size(o.cipher)) fail("the key length does not fit the cipher");
}

}

// EncryptedPrivateKeyInfo of a PKCS#8 PrivateKeyInfo (DER)
template <SpanConvertible DT, SpanConvertible PT>
std::vector<unsigned char> encrypt_private_key(DT&& pkcs8_der, PT&& password, pbes2_options const& options = {})
{
    using namespace pbes2_detail;
    const cspan plain = cipher_detail::as_byte_span(std::forward<DT>(pkcs8_der));
    unsigned char salt[16], iv[16];
    pubkey_detail::fill_random(options.rng, salt, sizeof salt);
    pubkey_detail::fill_random(options.rng, iv, sizeof iv);
    bytes key = derive(options, cipher_detail::as_byte_span(std::forward<PT>(password)), salt, key_size(options.cipher));
    bytes c = algorithm(options, salt, iv);
    const bytes ct = aes_cbc(true, key, iv, plain);
    ecdsa_detail::wipe(key.data(), key.size());
    der_octets(c, ct.data(), ct.size());
    return der_sequence(c);
}

// the PKCS#8 PrivateKeyInfo (DER) of an EncryptedPrivateKeyInfo
template <SpanConvertible DT, SpanConvertible PT>
std::vector<unsigned char> decrypt_private_key(DT&& encrypted_der, PT&& password, pbes2_limits const& limits = {})
{
    using namespace pbes2_detail;
    const cspan der = cipher_detail::as_byte_span(std::forward<DT>(encrypted_der));
    der_reader outer{ der };
    cspan seq, alg_seq, oid, c, data, salt, iv;
    if (!outer.next(0x30, seq) || !outer.empty()) fail("wrong EncryptedPrivateKeyInfo");
    der_reader r{ seq };
    if (!r.next(0x30, alg_seq) || !r.next(0x04, data) || !r.empty()) fail("wrong EncryptedPrivateKeyInfo");
    der_reader a{ alg_seq };
    if (!a.next(0x06, c, oid)) fail("wrong EncryptedPrivateKeyInfo");
    if (!same(oid, der_oid(oid_pbes2))) fail("an unsupported encryption (PBES2 expected)");
    pbes2_options o;
    read_algorithm(a.s, o, salt, iv, limits);
    bytes key = derive(o, cipher_detail::as_byte_span(std::forward<PT>(password)), salt, key_size(o.cipher));
    bytes plain;
    try {
        plain = aes_cbc(false, key, iv, data);
    } catch (std::exception const&) {
        ecdsa_detail::wipe(key.data(), key.size());
        fail("wrong password or damaged data");
    }
    ecdsa_detail::wipe(key.data(), key.size());
    if (!keys_detail::is_pkcs8(plain)) {
        ecdsa_detail::wipe(plain.data(), plain.size());
        fail("wrong password or damaged data");
    }
    return plain;
}

// "ENCRYPTED PRIVATE KEY"
template <keys_detail::KeyType TagT, SpanConvertible KT, SpanConvertible PT>
std::string private_key_to_pem(TagT const& tag, KT&& priv, PT&& password, pbes2_options const& options = {})
{
    auto der = private_key_to_der(tag, std::forward<KT>(priv));
    const auto enc = encrypt_private_key(der, std::forward<PT>(password), options);
    ecdsa_detail::wipe(der.data(), der.size());
    return pem_encode("ENCRYPTED PRIVATE KEY", enc);
}

// the first "ENCRYPTED PRIVATE KEY" block, or a key without encryption
template <keys_detail::KeyType TagT, SpanConvertible PT>
std::vector<unsigned char> private_key_from_pem(TagT const& tag, std::string_view pem, PT&& password, pbes2_limits const& limits = {})
{
    for (auto const& b : pem_decode_all(pem)) {
        if (b.label == "ENCRYPTED PRIVATE KEY") {
            auto der = decrypt_private_key(b.data, std::forward<PT>(password), limits);
            auto r = private_key_from_der(tag, der);
            ecdsa_detail::wipe(der.data(), der.size());
            return r;
        }
    }
    return private_key_from_pem(tag, pem);
}

}
