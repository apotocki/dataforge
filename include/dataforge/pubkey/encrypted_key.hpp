/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// The encrypted private keys of PKCS#8 (EncryptedPrivateKeyInfo, RFC 5958):
//
//   PBES2 (RFC 8018): the key from a password by PBKDF2 (HMAC with SHA-1, SHA-224, SHA-256, SHA-384,
//     SHA-512, SM3 or Streebog-512) or scrypt (RFC 7914); AES-128/192/256-CBC, SM4-CBC, DES-EDE3-CBC or
//     DES-CBC with PKCS#7 padding, or Kuznyechik / Magma in CTR-ACPKM, with or without OMAC (RFC 9337).
//     "ENCRYPTED PRIVATE KEY" in PEM, as OpenSSL 3 writes it (openssl pkcs8 -topk8 -v2 aes-256-cbc,
//     -scrypt, -v2 sm4-cbc -v2prf hmacWithSM3; gost-engine: -v2 kuznyechik-ctr-acpkm); also the HMAC-SM3 of GmSSL.
//   PBES1 (RFC 8018 section 6.1: MD2, MD5 or SHA-1 with DES-CBC or RC2-CBC of 64 bits) and the PBE of
//     PKCS#12 (RFC 7292 appendix C: SHA-1 with 3-key and 2-key Triple DES, RC2-CBC of 128 or 40 bits,
//     RC4 of 128 or 40 bits) for the old files (openssl pkcs8 -topk8 -v1 PBE-SHA1-3DES ...). They are
//     weak (one DES key, few iterations): read them, write them only for old software.
//
//     std::string pem = private_key_to_pem(ec_p256, priv, "password"sv);       // PBKDF2-HMAC-SHA256, AES-256-CBC
//     auto priv = private_key_from_pem(ec_p256, pem, "password"sv);            // also takes a PEM without encryption
//     auto der = encrypt_private_key(pkcs8_der, "password"sv, { .kdf = pbes2_kdf::scrypt });
//     auto der = encrypt_private_key(pkcs8_der, "password"sv, { .prf = pbes2_prf::hmac_streebog512,
//         .cipher = pbes2_cipher::kuznyechik_ctr_acpkm_omac });                // RFC 9337
//     auto der = encrypt_private_key(pkcs8_der, "password"sv, { .iterations = 2048, .legacy = pbe_legacy::sha1_3des });
//     auto pkcs8 = decrypt_private_key(der, "password"sv);                     // any of them -> read_private_key, ...
//     auto scheme = read_encrypted_key_scheme(der);                            // its options, salt and IV: no password
//
// The salt (16 bytes; 8 for PBES1 and PKCS#12) and the IV or the UKM come from pubkey_random (the system
// generator unless given). The password of PKCS#12 is taken as UTF-8 (converted to the BMPString of the
// standard, as OpenSSL 3 does). CTR-ACPKM uses the sections of gost-engine (4096 bytes for Kuznyechik, 1024
// for Magma). A wrong password throws std::invalid_argument ("wrong password or damaged data"); so do unknown
// schemes and broken structures. The work of a file read is that of its parameters: pbes2_limits caps the
// PBKDF2 / PBES1 / PKCS#12 iterations and the scrypt memory before the derivation starts.

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "keys.hpp"
#include "../ciphers/aes.hpp"
#include "../ciphers/ctr_acpkm.hpp"
#include "../ciphers/des.hpp"
#include "../ciphers/rc2.hpp"
#include "../ciphers/rc4.hpp"
#include "../ciphers/sm4.hpp"
#include "../hashes/gost_kdf.hpp"
#include "../hashes/kdf.hpp"
#include "../hashes/md2.hpp"
#include "../hashes/md5.hpp"
#include "../hashes/scrypt.hpp"
#include "../hashes/sha1.hpp"
#include "../hashes/sha2.hpp"
#include "../hashes/sm3.hpp"
#include "../hashes/streebog.hpp"

namespace dataforge {

enum class pbes2_kdf { pbkdf2, scrypt };
// hmac_sm3_gmssl: HMAC-SM3 under the OID of GmSSL (1.2.156.10197.1.401.2, written without the NULL parameters),
// which GmSSL alone reads; hmac_sm3 is the hmacWithSM3 of OpenSSL (1.2.156.10197.1.401.3.1)
enum class pbes2_prf { hmac_sha1, hmac_sha224, hmac_sha256, hmac_sha384, hmac_sha512, hmac_sm3, hmac_streebog512, hmac_sm3_gmssl };
enum class pbes2_cipher
{
    aes128_cbc, aes192_cbc, aes256_cbc,
    sm4_cbc, des_ede3_cbc, des_cbc,
    kuznyechik_ctr_acpkm, kuznyechik_ctr_acpkm_omac, magma_ctr_acpkm, magma_ctr_acpkm_omac
};

// the old schemes: PBES1 (pbeWith<hash>And<cipher>-CBC) and the PBE of PKCS#12 (pbeWithSHAAnd<cipher>)
enum class pbe_legacy
{
    none,
    md2_des, md5_des, sha1_des, md2_rc2, md5_rc2, sha1_rc2,
    sha1_rc4_128, sha1_rc4_40, sha1_3des, sha1_2des, sha1_rc2_128, sha1_rc2_40
};

struct pbes2_options
{
    pbes2_kdf kdf = pbes2_kdf::pbkdf2;
    uint_least64_t iterations = 600000;     // PBKDF2 (OWASP 2023 for HMAC-SHA256); also PBES1 and PKCS#12
    pbes2_prf prf = pbes2_prf::hmac_sha256; // PBKDF2
    uint_least64_t scrypt_n = 1 << 17;      // scrypt: N, r, p (RFC 7914; OWASP: 2^17, 8, 1)
    uint_least32_t scrypt_r = 8;
    uint_least32_t scrypt_p = 1;
    pbes2_cipher cipher = pbes2_cipher::aes256_cbc;
    pbe_legacy legacy = pbe_legacy::none;   // not none: that old scheme in place of PBES2
    pubkey_random rng = {};
    progress_callback progress = {};        // optional: the progress of the key derivation (detail/progress.hpp)
};

// what a file read may ask: the PBKDF2 (PBES1, PKCS#12) iterations, the memory of scrypt (128 r N bytes)
struct pbes2_limits
{
    uint_least64_t max_iterations = 10000000;
    uint_least64_t max_scrypt_memory = uint_least64_t{ 1 } << 30;
    progress_callback progress = {};         // optional: the progress of the key derivation of the read; false cancels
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
    "1.2.840.113549.2.10", "1.2.840.113549.2.11", "1.2.156.10197.1.401.3.1", "1.2.643.7.1.1.4.2", "1.2.156.10197.1.401.2" };
inline constexpr const char* cipher_oids[] = { "2.16.840.1.101.3.4.1.2", "2.16.840.1.101.3.4.1.22", "2.16.840.1.101.3.4.1.42",
    "1.2.156.10197.1.104.2", "1.2.840.113549.3.7", "1.3.14.3.2.7",
    "1.2.643.7.1.1.5.2.1", "1.2.643.7.1.1.5.2.2", "1.2.643.7.1.1.5.1.1", "1.2.643.7.1.1.5.1.2" };
inline constexpr size_t n_prfs = sizeof prf_oids / sizeof prf_oids[0];
inline constexpr size_t n_ciphers = sizeof cipher_oids / sizeof cipher_oids[0];
// pbe_legacy (from md2_des) in its order
inline constexpr const char* legacy_oids[] = { "1.2.840.113549.1.5.1", "1.2.840.113549.1.5.3", "1.2.840.113549.1.5.10",
    "1.2.840.113549.1.5.4", "1.2.840.113549.1.5.6", "1.2.840.113549.1.5.11",
    "1.2.840.113549.1.12.1.1", "1.2.840.113549.1.12.1.2", "1.2.840.113549.1.12.1.3", "1.2.840.113549.1.12.1.4",
    "1.2.840.113549.1.12.1.5", "1.2.840.113549.1.12.1.6" };

[[noreturn]] inline void fail(std::string const& what)
{
    throw std::invalid_argument("encrypted key: " + what);
}

inline bool is_gost(pbes2_cipher c) noexcept { return c >= pbes2_cipher::kuznyechik_ctr_acpkm; }
inline bool is_kuznyechik(pbes2_cipher c) noexcept { return c == pbes2_cipher::kuznyechik_ctr_acpkm || c == pbes2_cipher::kuznyechik_ctr_acpkm_omac; }
inline bool has_omac(pbes2_cipher c) noexcept { return c == pbes2_cipher::kuznyechik_ctr_acpkm_omac || c == pbes2_cipher::magma_ctr_acpkm_omac; }

inline size_t key_size(pbes2_cipher c) noexcept
{
    switch (c) {
    case pbes2_cipher::aes128_cbc: case pbes2_cipher::sm4_cbc: return 16;
    case pbes2_cipher::aes192_cbc: case pbes2_cipher::des_ede3_cbc: return 24;
    case pbes2_cipher::des_cbc: return 8;
    default: return 32;
    }
}

// the IV of a CBC cipher; the UKM of the GOST ones
inline size_t iv_size(pbes2_cipher c) noexcept
{
    if (is_gost(c)) return is_kuznyechik(c) ? 16 : 12;
    return c == pbes2_cipher::des_ede3_cbc || c == pbes2_cipher::des_cbc ? 8 : 16;
}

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

template <typename ChainT>
bytes run(ChainT&& chain, cspan data)
{
    bytes out;
    (quark_push_iterator{ std::forward<ChainT>(chain), std::back_inserter(out) } << data).finish();
    return out;
}

inline bytes derive(pbes2_options const& o, cspan password, cspan salt, size_t size)
{
    if (o.kdf == pbes2_kdf::scrypt) return dataforge::scrypt(password, salt, o.scrypt_n, o.scrypt_r, o.scrypt_p, size, o.progress);
    switch (o.prf) {
    case pbes2_prf::hmac_sha1: return pbkdf2(sha1, password, salt, o.iterations, size, o.progress);
    case pbes2_prf::hmac_sha224: return pbkdf2(sha224, password, salt, o.iterations, size, o.progress);
    case pbes2_prf::hmac_sha256: return pbkdf2(sha256, password, salt, o.iterations, size, o.progress);
    case pbes2_prf::hmac_sha384: return pbkdf2(sha384, password, salt, o.iterations, size, o.progress);
    case pbes2_prf::hmac_sha512: return pbkdf2(sha512, password, salt, o.iterations, size, o.progress);
    case pbes2_prf::hmac_sm3: case pbes2_prf::hmac_sm3_gmssl: return pbkdf2(sm3, password, salt, o.iterations, size, o.progress);
    case pbes2_prf::hmac_streebog512: return pbkdf2(streebog512, password, salt, o.iterations, size, o.progress);
    }
    fail("unknown PRF");
}

// a CBC cipher with PKCS#7 padding
inline bytes cbc_crypt(pbes2_cipher c, bool encrypt, cspan key, cspan iv, cspan data)
{
    auto go = [&](auto q) { return encrypt ? run(int8 | q / int8, data) : run(int8 / q | int8, data); };
    const auto m = cbc(iv, padding_type::pkcs);
    switch (c) {
    case pbes2_cipher::sm4_cbc: return go(sm4(key, m));
    case pbes2_cipher::des_ede3_cbc: return go(des(3, key, m));
    case pbes2_cipher::des_cbc: return go(des(1, key, m));
    default: return go(aes(128, key, m));
    }
}

// RFC 9337: CTR-ACPKM with IV = ukm[0, n - 8); the OMAC variant: K1 || K2 = KDF_TREE(DK, "kdf tree",
// ukm[n - 8, n)), M || OMAC(K2, M) encrypted with K1. Decryption checks the MAC (false: damaged).
inline bool gost_crypt(pbes2_cipher c, bool encrypt, cspan dk, cspan ukm, bytes& data)
{
    const gost_kexp_cipher gc = is_kuznyechik(c) ? gost_kexp_cipher::kuznyechik : gost_kexp_cipher::magma;
    const size_t n = ukm.size(), bs = gost_kexp_detail::block(gc);
    const cspan iv = ukm.first(n - 8);
    if (!has_omac(c)) {
        data = ctr_acpkm(gc, dk, iv, data);
        return true;
    }
    using namespace std::string_view_literals;
    bytes keys = kdf_tree_gostr3411_2012_256(dk, "kdf tree"sv, ukm.subspan(n - 8), 64);
    const cspan k1 = cspan{ keys }.first(32), k2 = cspan{ keys }.subspan(32);
    auto omac = [&](cspan m) {
        return gc == gost_kexp_cipher::kuznyechik ? run(int8 | cmac(kuznyechik(k2)), m) : run(int8 | cmac(magma(k2)), m);
    };
    bool ok = true;
    if (encrypt) {
        const bytes t = omac(data);
        data.insert(data.end(), t.begin(), t.end());
        data = ctr_acpkm(gc, k1, iv, data);
    } else {
        if (data.size() < bs) ok = false;
        else {
            data = ctr_acpkm(gc, k1, iv, data);
            const bytes t = omac(cspan{ data }.first(data.size() - bs));
            unsigned char d = 0;
            for (size_t i = 0; i < bs; ++i) d |= static_cast<unsigned char>(t[i] ^ data[data.size() - bs + i]);
            ok = !d;
            data.resize(data.size() - bs);
        }
    }
    ecdsa_detail::wipe(keys.data(), keys.size());
    return ok;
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
            if (o.prf != pbes2_prf::hmac_sm3_gmssl) {
                prf.push_back(0x05);
                prf.push_back(0x00);
            }
            append(kdf_params, der_sequence(prf));
        }
    }
    append(kdf, der_sequence(kdf_params));
    bytes enc = der_oid(cipher_oids[static_cast<int>(o.cipher)]);
    if (is_gost(o.cipher)) {
        bytes ukm;
        der_octets(ukm, iv.data(), iv.size());
        append(enc, der_sequence(ukm)); // Gost3412-15-Encryption-Parameters
    } else {
        der_octets(enc, iv.data(), iv.size());
    }
    bytes params = der_sequence(kdf);
    append(params, der_sequence(enc));
    bytes alg = der_oid(oid_pbes2);
    append(alg, der_sequence(params));
    return der_sequence(alg);
}

// the parameters of PBES2 read into the options; the salt and the IV (the UKM)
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
            for (size_t i = 0; i < n_prfs && !found; ++i) {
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
    if (!e.next(0x06, c, oid)) fail("wrong encryption scheme parameters");
    bool found = false;
    for (size_t i = 0; i < n_ciphers && !found; ++i) {
        if (same(oid, der_oid(cipher_oids[i]))) {
            o.cipher = static_cast<pbes2_cipher>(i);
            found = true;
        }
    }
    if (!found) fail("an unsupported encryption scheme");
    if (is_gost(o.cipher)) {
        cspan gp;
        if (!e.next(0x30, gp) || !e.empty()) fail("wrong encryption scheme parameters");
        der_reader g{ gp };
        if (!g.next(0x04, iv) || !g.empty()) fail("wrong encryption scheme parameters");
    } else if (!e.next(0x04, iv) || !e.empty()) {
        fail("wrong encryption scheme parameters");
    }
    if (iv.size() != iv_size(o.cipher)) fail("wrong encryption scheme parameters");
    if (key_length && key_length != key_size(o.cipher)) fail("the key length does not fit the cipher");
}

// ---- PBES1 and the PBE of PKCS#12

inline bool is_pkcs12(pbe_legacy l) noexcept { return l >= pbe_legacy::sha1_rc4_128; }

// the digest of data
inline bytes digest(pbe_legacy l, cspan data)
{
    if (l == pbe_legacy::md2_des || l == pbe_legacy::md2_rc2) return run(int8 | md2, data);
    if (l == pbe_legacy::md5_des || l == pbe_legacy::md5_rc2) return run(int8 | md5, data);
    return run(int8 | sha1, data);
}

// PBKDF1 (RFC 8018 section 5.1): T = Hash^c(P || S), the key T[0, 8), the IV T[8, 16)
inline bytes pbkdf1(pbe_legacy l, cspan password, cspan salt, uint_least64_t iterations, progress_detail::reporter& pr)
{
    bytes t(password.begin(), password.end());
    t.insert(t.end(), salt.begin(), salt.end());
    try {
        for (uint_least64_t i = 0; i < iterations; ++i) {
            bytes h = digest(l, t);
            ecdsa_detail::wipe(t.data(), t.size());
            t.swap(h);
            pr.advance();
        }
    } catch (...) {
        ecdsa_detail::wipe(t.data(), t.size());
        throw;
    }
    t.resize(16);
    return t;
}

// the password as a BMPString with the two zero bytes (from UTF-8; UTF-16 with surrogates)
inline bytes bmp_password(cspan p)
{
    bytes out;
    for (size_t i = 0; i < p.size();) {
        uint_least32_t cp = p[i];
        size_t len = cp < 0x80 ? 1 : (cp & 0xe0) == 0xc0 ? 2 : (cp & 0xf0) == 0xe0 ? 3 : (cp & 0xf8) == 0xf0 ? 4 : 0;
        if (!len || i + len > p.size()) fail("the password is not UTF-8");
        if (len > 1) cp &= 0x7f >> len;
        for (size_t k = 1; k < len; ++k) {
            if ((p[i + k] & 0xc0) != 0x80) fail("the password is not UTF-8");
            cp = (cp << 6) | (p[i + k] & 0x3f);
        }
        i += len;
        if (cp >= 0x10000) {
            cp -= 0x10000;
            const uint_least32_t hi = 0xd800 + (cp >> 10), lo = 0xdc00 + (cp & 0x3ff);
            out.insert(out.end(), { static_cast<unsigned char>(hi >> 8), static_cast<unsigned char>(hi), static_cast<unsigned char>(lo >> 8), static_cast<unsigned char>(lo) });
        } else {
            out.insert(out.end(), { static_cast<unsigned char>(cp >> 8), static_cast<unsigned char>(cp) });
        }
    }
    out.insert(out.end(), { 0, 0 });
    return out;
}

// the KDF of PKCS#12 (RFC 7292 appendix B.2) with SHA-1: id 1 the key, 2 the IV
inline bytes pkcs12_kdf(cspan bmp_pass, cspan salt, uint_least64_t iterations, unsigned char id, size_t size, progress_detail::reporter& pr)
{
    constexpr size_t u = 20, v = 64;
    auto fill = [](cspan x) {
        bytes r(x.empty() ? 0 : v * ((x.size() + v - 1) / v));
        for (size_t i = 0; i < r.size(); ++i) r[i] = x[i % x.size()];
        return r;
    };
    bytes i_ = fill(salt), p = fill(bmp_pass);
    i_.insert(i_.end(), p.begin(), p.end());
    ecdsa_detail::wipe(p.data(), p.size());
    progress_detail::wipe_guard wi{ i_ };
    bytes out;
    while (out.size() < size) {
        bytes a(v, id);
        progress_detail::wipe_guard wa{ a };
        a.insert(a.end(), i_.begin(), i_.end());
        try {
            for (uint_least64_t c = 0; c < iterations; ++c) {
                bytes h = digest(pbe_legacy::sha1_3des, a);
                ecdsa_detail::wipe(a.data(), a.size());
                a.swap(h);
                pr.advance();
            }
        } catch (...) {
            ecdsa_detail::wipe(out.data(), out.size());
            throw;
        }
        out.insert(out.end(), a.begin(), a.end());
        if (out.size() >= size) break;
        // I_j = (I_j + B + 1) mod 2^(8 v), B = A repeated
        for (size_t j = 0; j < i_.size(); j += v) {
            unsigned int carry = 1;
            for (size_t k = v; k > 0; --k) {
                carry += i_[j + k - 1] + a[(k - 1) % u];
                i_[j + k - 1] = static_cast<unsigned char>(carry);
                carry >>= 8;
            }
        }
    }
    out.resize(size);
    return out;
}

// the key and the IV of the scheme (PBKDF1, the KDF of PKCS#12); progress: a step per hash iteration
inline void legacy_keys(pbe_legacy l, cspan password, cspan salt, uint_least64_t iterations, bytes& key, bytes& iv,
    progress_callback const& progress)
{
    if (is_pkcs12(l)) {
        bytes pw = bmp_password(password);
        progress_detail::wipe_guard wp{ pw };
        const size_t ks = l == pbe_legacy::sha1_rc4_128 || l == pbe_legacy::sha1_rc2_128 ? 16
            : l == pbe_legacy::sha1_rc4_40 || l == pbe_legacy::sha1_rc2_40 ? 5 : l == pbe_legacy::sha1_3des ? 24 : 16;
        const bool has_iv = l != pbe_legacy::sha1_rc4_128 && l != pbe_legacy::sha1_rc4_40;
        progress_detail::reporter pr{ progress, ((ks + 19) / 20 + (has_iv ? 1 : 0)) * iterations };
        key = pkcs12_kdf(pw, salt, iterations, 1, ks, pr);
        if (has_iv) iv = pkcs12_kdf(pw, salt, iterations, 2, 8, pr);
    } else {
        progress_detail::reporter pr{ progress, iterations };
        bytes t = pbkdf1(l, password, salt, iterations, pr);
        key.assign(t.begin(), t.begin() + 8);
        iv.assign(t.begin() + 8, t.end());
        ecdsa_detail::wipe(t.data(), t.size());
    }
}

// the cipher of the scheme over data (PKCS#7 padding for the block ciphers); throws on a bad padding
inline bytes legacy_cipher(pbe_legacy l, bool encrypt, cspan key, cspan iv, cspan data)
{
    auto go = [&](auto q) { return encrypt ? run(int8 | q / int8, data) : run(int8 / q | int8, data); };
    bytes out;
    switch (l) {
    case pbe_legacy::md2_des: case pbe_legacy::md5_des: case pbe_legacy::sha1_des:
        out = go(des(1, key, cbc(iv, padding_type::pkcs))); break;
    case pbe_legacy::md2_rc2: case pbe_legacy::md5_rc2: case pbe_legacy::sha1_rc2:
        out = go(rc2_qrk<1024, throw_error_handler, block_cipher_mode>{ std::span{ key }, 64, cbc(iv, padding_type::pkcs) }); break;
    case pbe_legacy::sha1_rc2_128: case pbe_legacy::sha1_rc2_40:
        out = go(rc2_qrk<1024, throw_error_handler, block_cipher_mode>{ std::span{ key }, key.size() * 8, cbc(iv, padding_type::pkcs) }); break;
    case pbe_legacy::sha1_3des: out = go(des(3, key, cbc(iv, padding_type::pkcs))); break;
    case pbe_legacy::sha1_2des: { // two-key Triple DES: K1 K2 K1
        bytes k3(key.begin(), key.end());
        k3.insert(k3.end(), key.begin(), key.begin() + 8);
        out = go(des(3, k3, cbc(iv, padding_type::pkcs)));
        ecdsa_detail::wipe(k3.data(), k3.size());
        break;
    }
    default: out = run(int8 | rc4(key) / int8, data); break; // RC4: the same both ways
    }
    return out;
}

inline bytes legacy_algorithm(pbe_legacy l, cspan salt, uint_least64_t iterations)
{
    bytes params;
    der_octets(params, salt.data(), salt.size());
    der_uint(params, iterations);
    bytes alg = der_oid(legacy_oids[static_cast<int>(l) - 1]);
    append(alg, der_sequence(params));
    return der_sequence(alg);
}

// the parts of an EncryptedPrivateKeyInfo, its parameters checked (pbes2_limits too)
struct encrypted_parts
{
    pbes2_options options; // legacy: the old scheme and its iterations; otherwise PBES2
    cspan salt, iv, data;  // iv: the IV or the UKM of PBES2 (none for the old schemes)
};

inline encrypted_parts parse_encrypted(cspan der, pbes2_limits const& limits)
{
    encrypted_parts e;
    der_reader outer{ der };
    cspan seq, alg_seq, oid, c;
    if (!outer.next(0x30, seq) || !outer.empty()) fail("wrong EncryptedPrivateKeyInfo");
    der_reader r{ seq };
    if (!r.next(0x30, alg_seq) || !r.next(0x04, e.data) || !r.empty()) fail("wrong EncryptedPrivateKeyInfo");
    der_reader a{ alg_seq };
    if (!a.next(0x06, c, oid)) fail("wrong EncryptedPrivateKeyInfo");
    if (same(oid, der_oid(oid_pbes2))) {
        read_algorithm(a.s, e.options, e.salt, e.iv, limits);
        return e;
    }
    // PBES1, PKCS#12
    size_t li = 0;
    while (li < std::size(legacy_oids) && !same(oid, der_oid(legacy_oids[li]))) ++li;
    if (li == std::size(legacy_oids)) fail("an unsupported encryption (PBES2, PBES1 or the PBE of PKCS#12 expected)");
    const auto l = static_cast<pbe_legacy>(li + 1);
    cspan params;
    uint_least64_t iterations = 0;
    der_reader pr{ a.s };
    if (!pr.next(0x30, params) || !pr.empty()) fail("wrong PBE parameters");
    der_reader p{ params };
    if (!p.next(0x04, e.salt) || !read_uint(p, iterations) || !p.empty() || !iterations || e.salt.empty()) fail("wrong PBE parameters");
    if (!is_pkcs12(l) && e.salt.size() != 8) fail("wrong PBE parameters");
    if (iterations > limits.max_iterations) fail("more iterations than pbes2_limits allows");
    e.options.legacy = l;
    e.options.iterations = iterations;
    return e;
}

}

// the scheme of an encrypted key, read without the password
struct encrypted_key_scheme
{
    pbes2_options options;              // kdf, prf, cipher, iterations, scrypt_n / r / p; or legacy and iterations
    std::vector<unsigned char> salt;
    std::vector<unsigned char> iv;      // the IV (the UKM of the GOST ciphers); empty for the old schemes
};

// the scheme of an EncryptedPrivateKeyInfo, checked as decrypt_private_key checks it (pbes2_limits too); nothing
// is decrypted
template <SpanConvertible DT>
encrypted_key_scheme read_encrypted_key_scheme(DT&& encrypted_der, pbes2_limits const& limits = {})
{
    const auto e = pbes2_detail::parse_encrypted(cipher_detail::as_byte_span(std::forward<DT>(encrypted_der)), limits);
    encrypted_key_scheme s;
    s.options = e.options;
    s.salt.assign(e.salt.begin(), e.salt.end());
    s.iv.assign(e.iv.begin(), e.iv.end());
    return s;
}

// EncryptedPrivateKeyInfo of a PKCS#8 PrivateKeyInfo (DER)
template <SpanConvertible DT, SpanConvertible PT>
std::vector<unsigned char> encrypt_private_key(DT&& pkcs8_der, PT&& password, pbes2_options const& options = {})
{
    using namespace pbes2_detail;
    const cspan plain = cipher_detail::as_byte_span(std::forward<DT>(pkcs8_der));
    const cspan pw = cipher_detail::as_byte_span(std::forward<PT>(password));
    if (options.legacy != pbe_legacy::none) {
        if (!options.iterations) fail("the iteration count must be at least 1");
        unsigned char salt[8];
        pubkey_detail::fill_random(options.rng, salt, sizeof salt);
        bytes c = legacy_algorithm(options.legacy, salt, options.iterations);
        bytes key, iv;
        progress_detail::wipe_guard wk{ key }, wv{ iv };
        legacy_keys(options.legacy, pw, salt, options.iterations, key, iv, options.progress);
        const bytes ct = legacy_cipher(options.legacy, true, key, iv, plain);
        der_octets(c, ct.data(), ct.size());
        return der_sequence(c);
    }
    unsigned char salt[16], iv[16];
    const cspan ivs{ iv, iv_size(options.cipher) };
    pubkey_detail::fill_random(options.rng, salt, sizeof salt);
    pubkey_detail::fill_random(options.rng, iv, ivs.size());
    bytes key = derive(options, pw, salt, key_size(options.cipher));
    bytes c = algorithm(options, salt, ivs);
    bytes ct;
    if (is_gost(options.cipher)) {
        ct.assign(plain.begin(), plain.end());
        gost_crypt(options.cipher, true, key, ivs, ct);
    } else {
        ct = cbc_crypt(options.cipher, true, key, ivs, plain);
    }
    ecdsa_detail::wipe(key.data(), key.size());
    der_octets(c, ct.data(), ct.size());
    return der_sequence(c);
}

// the PKCS#8 PrivateKeyInfo (DER) of an EncryptedPrivateKeyInfo
template <SpanConvertible DT, SpanConvertible PT>
std::vector<unsigned char> decrypt_private_key(DT&& encrypted_der, PT&& password, pbes2_limits const& limits = {})
{
    using namespace pbes2_detail;
    encrypted_parts e = parse_encrypted(cipher_detail::as_byte_span(std::forward<DT>(encrypted_der)), limits);
    const cspan data = e.data, salt = e.salt, iv = e.iv;
    const cspan pw = cipher_detail::as_byte_span(std::forward<PT>(password));
    bytes plain;
    if (e.options.legacy != pbe_legacy::none) {
        const auto l = e.options.legacy;
        bytes lkey, liv;
        progress_detail::wipe_guard wk{ lkey }, wv{ liv };
        legacy_keys(l, pw, salt, e.options.iterations, lkey, liv, limits.progress); // outside the try: a cancellation passes
        try {
            plain = legacy_cipher(l, false, lkey, liv, data);
        } catch (std::invalid_argument const& e) {
            if (std::string_view{ e.what() }.starts_with("encrypted key:")) throw;
            fail("wrong password or damaged data");
        } catch (std::exception const&) {
            fail("wrong password or damaged data");
        }
    } else {
        pbes2_options& o = e.options;
        o.progress = limits.progress;
        bytes key = derive(o, pw, salt, key_size(o.cipher));
        bool ok = true;
        try {
            if (is_gost(o.cipher)) {
                plain.assign(data.begin(), data.end());
                ok = gost_crypt(o.cipher, false, key, iv, plain);
            } else {
                plain = cbc_crypt(o.cipher, false, key, iv, data);
            }
        } catch (std::exception const&) {
            ok = false;
        }
        ecdsa_detail::wipe(key.data(), key.size());
        if (!ok) {
            ecdsa_detail::wipe(plain.data(), plain.size());
            fail("wrong password or damaged data");
        }
    }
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
