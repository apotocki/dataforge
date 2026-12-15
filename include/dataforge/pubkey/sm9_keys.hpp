/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// The SM9 keys of sm9.hpp in PKCS#8 and PEM, as GmSSL writes them (the OIDs of GM/T 0080: sm9
// 1.2.156.10197.1.302, sm9sign .302.1, sm9keyagreement .302.2, sm9encrypt .302.3):
//
//     the master keys: PrivateKeyInfo { sm9, parameters sm9sign or sm9encrypt },
//         the private key SEQUENCE { INTEGER ks or ke, BIT STRING Ppub-s or Ppub-e }
//     the user keys: PrivateKeyInfo { sm9sign or sm9encrypt, no parameters },
//         the private key SEQUENCE { BIT STRING ds or de, BIT STRING Ppub-s or Ppub-e }
//     the master public keys: SEQUENCE { BIT STRING Ppub-s or Ppub-e },
//         PEM "SM9 SIGN MASTER PUBLIC KEY" or "SM9 ENC MASTER PUBLIC KEY"
//
//     std::string pem = sm9_master_key_to_pem(sm9_key_kind::sign_master, ks, "password"sv); // encrypted
//     std::string upem = sm9_user_key_to_pem(ds, ppubs);                                   // "PRIVATE KEY"
//     sm9_private_key k = sm9_private_key_from_pem(pem, "password"sv);   // k.kind, k.key, k.master_public_key
//     auto mpk = sm9_master_public_key_from_pem(sm9_master_public_key_to_pem(ppubs));
//
// The kind of a user key comes from its size (ds 65 bytes: signature, de 129 bytes: encryption); the
// keys of the key exchange (sm9_exchange_user_key) are written as encryption keys, as GmSSL does. GmSSL
// keeps its private keys only encrypted: PBES2 with PBKDF2-HMAC-SM3 (its OID: pbes2_prf::hmac_sm3_gmssl) and
// SM4-CBC (sm9_pbes2_options(), the default here; see encrypted_key.hpp). Read also: the user keys of gmsm (NULL parameters), the
// bare INTEGER of a master key and the bare BIT STRING of a user key inside PKCS#8, a bare BIT STRING
// as the master public key. The master public key of a master private key is checked against it.
// Wrong keys throw std::invalid_argument. Not constant-time.

#include <string>
#include <string_view>
#include <vector>

#include "sm9.hpp"
#include "pem.hpp"
#include "encrypted_key.hpp"

namespace dataforge {

enum class sm9_key_kind { sign_master, encrypt_master, sign_user, encrypt_user };

struct sm9_private_key
{
    sm9_key_kind kind;
    std::vector<unsigned char> key;               // ks or ke (32 bytes), ds (65), de (129)
    std::vector<unsigned char> master_public_key; // Ppub-s (129) or Ppub-e (65); empty if a user key had none
};

// PBES2 as GmSSL: PBKDF2-HMAC-SM3 (the OID of GmSSL), SM4-CBC
inline pbes2_options sm9_pbes2_options()
{
    pbes2_options o;
    o.prf = pbes2_prf::hmac_sm3_gmssl;
    o.cipher = pbes2_cipher::sm4_cbc;
    return o;
}

}

namespace dataforge::sm9_keys_detail {

using keys_detail::bytes;
using keys_detail::cspan;
using der_detail::der_reader;

inline constexpr const char* oid_sm9 = "1.2.156.10197.1.302";
inline constexpr const char* oid_sm9sign = "1.2.156.10197.1.302.1";
inline constexpr const char* oid_sm9encrypt = "1.2.156.10197.1.302.3";
inline constexpr const char* pem_sign_master_public = "SM9 SIGN MASTER PUBLIC KEY";
inline constexpr const char* pem_enc_master_public = "SM9 ENC MASTER PUBLIC KEY";

[[noreturn]] inline void fail(std::string const& what)
{
    throw std::invalid_argument("sm9: " + what);
}

inline bool is_sign(sm9_key_kind k) noexcept { return k == sm9_key_kind::sign_master || k == sm9_key_kind::sign_user; }

// the master public key of a master key
inline bytes master_public(sm9_key_kind kind, cspan k)
{
    if (kind == sm9_key_kind::sign_master) {
        const auto p = sm9_sign_master_public_key(k);
        return { p.begin(), p.end() };
    }
    const auto p = sm9_encrypt_master_public_key(k);
    return { p.begin(), p.end() };
}

// the master public key in 04 || x || y, checked
inline bytes check_master_public(bool sign, cspan p)
{
    if (sign) {
        const auto e = sm9_detail::encode_g2(sm9_detail::g2_point(p, "master public key"));
        return { e.begin(), e.end() };
    }
    const auto e = sm9_detail::encode_g1(sm9_detail::g1_point(p, "master public key"));
    return { e.begin(), e.end() };
}

inline bytes check_user_key(bool sign, cspan k)
{
    if (sign) {
        const auto e = sm9_detail::encode_g1(sm9_detail::g1_point(k, "private key"));
        return { e.begin(), e.end() };
    }
    const auto e = sm9_detail::encode_g2(sm9_detail::g2_point(k, "private key"));
    return { e.begin(), e.end() };
}

inline bytes algorithm(const char* oid, const char* params)
{
    bytes a = der_detail::der_oid(oid);
    if (params) keys_detail::append(a, der_detail::der_oid(params));
    return der_detail::der_sequence(a);
}

inline bytes pkcs8(bytes const& alg, bytes& inner)
{
    bytes c;
    der_detail::der_small_integer(c, 0);
    keys_detail::append(c, alg);
    der_detail::der_octets(c, inner.data(), inner.size());
    ecdsa_detail::wipe(inner.data(), inner.size());
    bytes r = der_detail::der_sequence(c);
    ecdsa_detail::wipe(c.data(), c.size());
    return r;
}

inline bytes master_key_der(sm9_key_kind kind, cspan k)
{
    if (kind != sm9_key_kind::sign_master && kind != sm9_key_kind::encrypt_master) fail("a master key kind expected");
    (void)sm9_detail::scalar_of(k, "master key");
    const bytes mpk = master_public(kind, k);
    bytes c;
    der_detail::der_integer(c, k.data(), k.size());
    der_detail::der_bit_string(c, mpk.data(), mpk.size());
    bytes inner = der_detail::der_sequence(c);
    ecdsa_detail::wipe(c.data(), c.size());
    return pkcs8(algorithm(oid_sm9, kind == sm9_key_kind::sign_master ? oid_sm9sign : oid_sm9encrypt), inner);
}

inline bytes user_key_der(cspan k, cspan mpk)
{
    if (k.size() != 65 && k.size() != 129) fail("wrong private key size (65 bytes ds or 129 bytes de expected)");
    const bool sign = k.size() == 65;
    const bytes key = check_user_key(sign, k);
    const bytes pub = check_master_public(sign, mpk);
    bytes c;
    der_detail::der_bit_string(c, key.data(), key.size());
    der_detail::der_bit_string(c, pub.data(), pub.size());
    bytes inner = der_detail::der_sequence(c);
    ecdsa_detail::wipe(c.data(), c.size());
    return pkcs8(algorithm(sign ? oid_sm9sign : oid_sm9encrypt, nullptr), inner);
}

inline bool is_oid(cspan oid_tlv, const char* dotted) { return keys_detail::same(oid_tlv, der_detail::der_oid(dotted)); }

inline sm9_private_key read_pkcs8(cspan der)
{
    const keys_detail::pkcs8_parts p = keys_detail::parse_pkcs8(der);
    sm9_private_key r;
    bool master;
    if (is_oid(p.alg.oid, oid_sm9)) {
        der_reader pr{ p.alg.params };
        cspan c, param;
        if (!pr.next(0x06, c, param) || !pr.empty()) fail("wrong master key (the parameters sm9sign or sm9encrypt expected)");
        if (is_oid(param, oid_sm9sign)) r.kind = sm9_key_kind::sign_master;
        else if (is_oid(param, oid_sm9encrypt)) r.kind = sm9_key_kind::encrypt_master;
        else fail("wrong master key (the parameters sm9sign or sm9encrypt expected)");
        master = true;
    } else {
        if (is_oid(p.alg.oid, oid_sm9sign)) r.kind = sm9_key_kind::sign_user;
        else if (is_oid(p.alg.oid, oid_sm9encrypt)) r.kind = sm9_key_kind::encrypt_user;
        else fail("not an SM9 key (sm9, sm9sign or sm9encrypt expected)");
        const auto params = p.alg.params;
        if (!params.empty() && !(params.size() == 2 && params[0] == 0x05 && params[1] == 0)) fail("wrong user key (parameters)");
        master = false;
    }
    const bool sign = is_sign(r.kind);
    der_reader in{ p.payload };
    cspan seq, a, pub;
    bool has_pub = false;
    der_reader body{ p.payload };
    if (in.peek() == 0x30) {
        if (!in.next(0x30, seq) || !in.empty()) fail("wrong private key structure");
        body = der_reader{ seq };
    }
    if (master) {
        if (!body.unsigned_integer(a) || a.size() > 32) fail("wrong master key");
    } else {
        if (!body.bit_string(a)) fail("wrong user key");
    }
    if (!body.empty()) {
        if (!body.bit_string(pub) || !body.empty()) fail("wrong private key structure");
        has_pub = true;
    }
    if (master) {
        r.key.assign(32 - a.size(), 0);
        r.key.insert(r.key.end(), a.begin(), a.end());
        (void)sm9_detail::scalar_of(r.key, "master key");
        r.master_public_key = master_public(r.kind, r.key);
        if (has_pub && !keys_detail::same(check_master_public(sign, pub), r.master_public_key)) fail("the master public key does not match the master key");
    } else {
        r.key = check_user_key(sign, a);
        if (has_pub) r.master_public_key = check_master_public(sign, pub);
    }
    return r;
}

}

namespace dataforge {

// PKCS#8 of a master key (ks or ke; the master public key is computed); kind: sign_master or encrypt_master
template <SpanConvertible KT>
std::vector<unsigned char> sm9_master_key_to_der(sm9_key_kind kind, KT&& key)
{
    return sm9_keys_detail::master_key_der(kind, cipher_detail::as_byte_span(std::forward<KT>(key)));
}

// PKCS#8 of a user key (ds with Ppub-s, de with Ppub-e)
template <SpanConvertible KT, SpanConvertible MKT>
std::vector<unsigned char> sm9_user_key_to_der(KT&& key, MKT&& master_public_key)
{
    return sm9_keys_detail::user_key_der(cipher_detail::as_byte_span(std::forward<KT>(key)),
        cipher_detail::as_byte_span(std::forward<MKT>(master_public_key)));
}

template <SpanConvertible KT>
std::string sm9_master_key_to_pem(sm9_key_kind kind, KT&& key)
{
    auto der = sm9_master_key_to_der(kind, std::forward<KT>(key));
    std::string r = pem_encode("PRIVATE KEY", der);
    ecdsa_detail::wipe(der.data(), der.size());
    return r;
}

// "ENCRYPTED PRIVATE KEY"
template <SpanConvertible KT, SpanConvertible PT>
std::string sm9_master_key_to_pem(sm9_key_kind kind, KT&& key, PT&& password, pbes2_options const& options = sm9_pbes2_options())
{
    auto der = sm9_master_key_to_der(kind, std::forward<KT>(key));
    const auto enc = encrypt_private_key(der, std::forward<PT>(password), options);
    ecdsa_detail::wipe(der.data(), der.size());
    return pem_encode("ENCRYPTED PRIVATE KEY", enc);
}

template <SpanConvertible KT, SpanConvertible MKT>
std::string sm9_user_key_to_pem(KT&& key, MKT&& master_public_key)
{
    auto der = sm9_user_key_to_der(std::forward<KT>(key), std::forward<MKT>(master_public_key));
    std::string r = pem_encode("PRIVATE KEY", der);
    ecdsa_detail::wipe(der.data(), der.size());
    return r;
}

// "ENCRYPTED PRIVATE KEY"
template <SpanConvertible KT, SpanConvertible MKT, SpanConvertible PT>
std::string sm9_user_key_to_pem(KT&& key, MKT&& master_public_key, PT&& password, pbes2_options const& options = sm9_pbes2_options())
{
    auto der = sm9_user_key_to_der(std::forward<KT>(key), std::forward<MKT>(master_public_key));
    const auto enc = encrypt_private_key(der, std::forward<PT>(password), options);
    ecdsa_detail::wipe(der.data(), der.size());
    return pem_encode("ENCRYPTED PRIVATE KEY", enc);
}

// any SM9 key in PKCS#8
template <SpanConvertible DT>
sm9_private_key sm9_private_key_from_der(DT&& der)
{
    return sm9_keys_detail::read_pkcs8(cipher_detail::as_byte_span(std::forward<DT>(der)));
}

// the first "PRIVATE KEY" block
inline sm9_private_key sm9_private_key_from_pem(std::string_view pem)
{
    auto der = pem_decode(pem, "PRIVATE KEY");
    auto r = sm9_private_key_from_der(der);
    ecdsa_detail::wipe(der.data(), der.size());
    return r;
}

// the first "ENCRYPTED PRIVATE KEY" block, or a key without encryption
template <SpanConvertible PT>
sm9_private_key sm9_private_key_from_pem(std::string_view pem, PT&& password, pbes2_limits const& limits = {})
{
    for (auto const& b : pem_decode_all(pem)) {
        if (b.label == "ENCRYPTED PRIVATE KEY") {
            auto der = decrypt_private_key(b.data, std::forward<PT>(password), limits);
            auto r = sm9_private_key_from_der(der);
            ecdsa_detail::wipe(der.data(), der.size());
            return r;
        }
    }
    return sm9_private_key_from_pem(pem);
}

// SEQUENCE { BIT STRING } of Ppub-s (129 bytes) or Ppub-e (65 bytes)
template <SpanConvertible PT>
std::vector<unsigned char> sm9_master_public_key_to_der(PT&& master_public_key)
{
    const auto p = cipher_detail::as_byte_span(std::forward<PT>(master_public_key));
    if (p.size() != 65 && p.size() != 129) sm9_keys_detail::fail("wrong master public key size (65 or 129 bytes expected)");
    const auto k = sm9_keys_detail::check_master_public(p.size() == 129, p);
    std::vector<unsigned char> c;
    der_detail::der_bit_string(c, k.data(), k.size());
    return der_detail::der_sequence(c);
}

// "SM9 SIGN MASTER PUBLIC KEY" or "SM9 ENC MASTER PUBLIC KEY"
template <SpanConvertible PT>
std::string sm9_master_public_key_to_pem(PT&& master_public_key)
{
    const auto der = sm9_master_public_key_to_der(std::forward<PT>(master_public_key));
    return pem_encode(der.size() > 100 ? sm9_keys_detail::pem_sign_master_public : sm9_keys_detail::pem_enc_master_public, der);
}

// Ppub-s (129 bytes) or Ppub-e (65 bytes); also a bare BIT STRING
template <SpanConvertible DT>
std::vector<unsigned char> sm9_master_public_key_from_der(DT&& der)
{
    const auto d = cipher_detail::as_byte_span(std::forward<DT>(der));
    der_detail::der_reader r{ d };
    std::span<const unsigned char> seq, bits;
    if (r.peek() == 0x30) {
        if (!r.next(0x30, seq) || !r.empty()) sm9_keys_detail::fail("wrong master public key");
        r = der_detail::der_reader{ seq };
    }
    if (!r.bit_string(bits) || !r.empty() || (bits.size() != 65 && bits.size() != 129)) sm9_keys_detail::fail("wrong master public key");
    return sm9_keys_detail::check_master_public(bits.size() == 129, bits);
}

// the first block of either label
inline std::vector<unsigned char> sm9_master_public_key_from_pem(std::string_view pem)
{
    for (auto const& b : pem_decode_all(pem)) {
        if (b.label == sm9_keys_detail::pem_sign_master_public || b.label == sm9_keys_detail::pem_enc_master_public) {
            auto k = sm9_master_public_key_from_der(b.data);
            if ((k.size() == 129) != (b.label == sm9_keys_detail::pem_sign_master_public)) sm9_keys_detail::fail("the master public key does not fit its PEM label");
            return k;
        }
    }
    sm9_keys_detail::fail("no \"SM9 SIGN MASTER PUBLIC KEY\" or \"SM9 ENC MASTER PUBLIC KEY\" block");
}

}
