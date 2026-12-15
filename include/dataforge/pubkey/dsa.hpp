/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// DSA (FIPS 186-4) with the deterministic k of RFC 6979 or a random one. Needs C++23 and numetron, as rsa.hpp.
// FIPS 186-5 no longer approves DSA for new signatures: it is here to verify and make the signatures of
// existing systems. The domain parameters are given to every function; the keys are big-endian, the private key
// the size of q, the public key the size of p.
//
//     auto params = dsa_generate_params(2048, 256);           // FIPS 186-4 A.1.1.2 and A.2.1
//     auto x = dsa_generate_private_key(params);
//     auto y = dsa_public_key(params, x);
//     int8 | dsa_sign(params, x, sha256)                      // DER: SEQUENCE { r, s }
//     int8 | dsa_verify(params, y, signature, sha256)         // nothing; throws if wrong
//     std::string pem = dsa_private_key_to_pem(params, x);    // PKCS#8; also SubjectPublicKeyInfo, "DSA PRIVATE KEY"
//     dsa_key k = dsa_private_key_from_pem(pem);              // the parameters with the keys
//
// Also dsa_sign_message, dsa_verify_message (-> bool), dsa_sign_digest, dsa_verify_digest, the formats of the
// parameters ("DSA PARAMETERS"). The digest is truncated to the size of q (its leftmost bits). The parameters are
// checked (q divides p - 1, g of order q) but p and q are not tested for primality. Wrong parameters or keys
// throw std::invalid_argument. Not constant-time.

#if (defined(_MSVC_LANG) ? _MSVC_LANG : __cplusplus) <= 202002L
#   error "dataforge/pubkey/dsa.hpp needs C++23 (it computes with numetron)"
#endif

#include <string>
#include <string_view>
#include <vector>

#include "../detail/pubkey/dsa.hpp"
#include "keys.hpp"
#include "pem.hpp"

namespace dataforge {

// domain parameters of p of L bits and q of N bits: (1024, 160), (2048, 224), (2048, 256), (3072, 256)
// progress (detail/progress.hpp): a step per prime candidate and per Miller-Rabin round, the total
// unknown; false cancels (operation_cancelled)
inline dsa_params dsa_generate_params(size_t L = 2048, size_t N = 256, pubkey_random const& rng = {}, progress_callback const& progress = {})
{
    return dsa_detail::generate_params(L, N, rng, progress);
}

// a random x in [1, q - 1], the size of q
inline std::vector<unsigned char> dsa_generate_private_key(dsa_params const& params, pubkey_random const& rng = {})
{
    const auto m = dsa_detail::load(params);
    return bigint_detail::to_bytes(dsa_detail::random_k(m, rng), m.qbytes);
}

// y = g^x mod p, the size of p
template <SpanConvertible KT>
std::vector<unsigned char> dsa_public_key(dsa_params const& params, KT&& priv)
{
    const auto m = dsa_detail::load(params);
    const auto x = dsa_detail::private_value(m, cipher_detail::as_byte_span(std::forward<KT>(priv)));
    return bigint_detail::to_bytes(numetron::powm(m.g, x, m.p), m.pbytes);
}

template <SpanConvertible KT, typename HashT>
auto dsa_sign(dsa_params const& params, KT&& priv, HashT const& hash, dsa_signature_format format = dsa_signature_format::der,
    pubkey_random rng = {})
{
    using hash_qrk_t = cvt_start_quark_t<HashT>;
    return dsa_sign_qrk<hash_qrk_t>{ {}, as_start(hash), params, cipher_detail::as_byte_span(std::forward<KT>(priv)), format, std::move(rng) } / int8;
}

template <SpanConvertible PT, SpanConvertible ST, typename HashT>
auto dsa_verify(dsa_params const& params, PT&& pub, ST&& signature, HashT const& hash, dsa_signature_format format = dsa_signature_format::der)
{
    using hash_qrk_t = cvt_start_quark_t<HashT>;
    return dsa_verify_qrk<hash_qrk_t>{ {}, as_start(hash), params, cipher_detail::as_byte_span(std::forward<PT>(pub)),
        cipher_detail::as_byte_span(std::forward<ST>(signature)), format } / int8;
}

// the signature of a digest computed elsewhere; the hash gives the k of RFC 6979
template <SpanConvertible KT, SpanConvertible DT, typename HashT>
std::vector<unsigned char> dsa_sign_digest(dsa_params const& params, KT&& priv, DT&& digest, HashT const& hash,
    dsa_signature_format format = dsa_signature_format::der, pubkey_random const& rng = {})
{
    const auto m = dsa_detail::load(params);
    const auto x = dsa_detail::private_value(m, cipher_detail::as_byte_span(std::forward<KT>(priv)));
    return dsa_detail::encode_signature(m, dsa_detail::sign_digest(m, as_start(hash), x, cipher_detail::as_byte_span(std::forward<DT>(digest)), rng), format);
}

template <SpanConvertible PT, SpanConvertible DT, SpanConvertible ST>
bool dsa_verify_digest(dsa_params const& params, PT&& pub, DT&& digest, ST&& signature, dsa_signature_format format = dsa_signature_format::der)
{
    const auto m = dsa_detail::load(params);
    const auto y = dsa_detail::public_value(m, cipher_detail::as_byte_span(std::forward<PT>(pub)));
    dsa_detail::signature sig;
    if (!dsa_detail::decode_signature(m, cipher_detail::as_byte_span(std::forward<ST>(signature)), format, sig)) return false;
    return dsa_detail::verify_digest(m, y, cipher_detail::as_byte_span(std::forward<DT>(digest)), sig);
}

template <SpanConvertible KT, SpanConvertible MT, typename HashT>
std::vector<unsigned char> dsa_sign_message(dsa_params const& params, KT&& priv, MT&& msg, HashT const& hash,
    dsa_signature_format format = dsa_signature_format::der, pubkey_random const& rng = {})
{
    bigint_detail::hasher<cvt_start_quark_t<HashT>> h{ as_start(hash) };
    return dsa_sign_digest(params, std::forward<KT>(priv), h.of(cipher_detail::as_byte_span(std::forward<MT>(msg))), hash, format, rng);
}

template <SpanConvertible PT, SpanConvertible MT, SpanConvertible ST, typename HashT>
bool dsa_verify_message(dsa_params const& params, PT&& pub, MT&& msg, ST&& signature, HashT const& hash,
    dsa_signature_format format = dsa_signature_format::der)
{
    bigint_detail::hasher<cvt_start_quark_t<HashT>> h{ as_start(hash) };
    return dsa_verify_digest(params, std::forward<PT>(pub), h.of(cipher_detail::as_byte_span(std::forward<MT>(msg))), std::forward<ST>(signature), format);
}

// the formats

// Dss-Parms (RFC 3279), "DSA PARAMETERS"
inline std::vector<unsigned char> dsa_params_to_der(dsa_params const& params)
{
    dsa_detail::load(params);
    return ffc_detail::params_der(ffc_detail::kind::dsa, dsa_detail::view(params));
}

inline std::string dsa_params_to_pem(dsa_params const& params) { return pem_encode("DSA PARAMETERS", dsa_params_to_der(params)); }

template <SpanConvertible DT>
dsa_params dsa_params_from_der(DT&& der)
{
    ffc_detail::params_view v;
    if (!ffc_detail::parse_params_der(ffc_detail::kind::dsa, cipher_detail::as_byte_span(std::forward<DT>(der)), v)) dsa_detail::fail("wrong Dss-Parms");
    auto p = dsa_detail::from_view(v);
    dsa_detail::load(p);
    return p;
}

inline dsa_params dsa_params_from_pem(std::string_view pem) { return dsa_params_from_der(pem_decode(pem, "DSA PARAMETERS")); }

// PKCS#8 (id-dsa with Dss-Parms, the INTEGER x)
template <SpanConvertible KT>
std::vector<unsigned char> dsa_private_key_to_der(dsa_params const& params, KT&& priv)
{
    const auto k = cipher_detail::as_byte_span(std::forward<KT>(priv));
    dsa_detail::private_value(dsa_detail::load(params), k);
    return ffc_detail::pkcs8(ffc_detail::kind::dsa, dsa_detail::view(params), ffc_detail::trimmed(k));
}

template <SpanConvertible KT>
std::string dsa_private_key_to_pem(dsa_params const& params, KT&& priv)
{
    auto der = dsa_private_key_to_der(params, std::forward<KT>(priv));
    std::string r = pem_encode("PRIVATE KEY", der);
    std::fill(der.begin(), der.end(), static_cast<unsigned char>(0));
    return r;
}

// the DSAPrivateKey of OpenSSL, "DSA PRIVATE KEY": { 0, p, q, g, y, x }
template <SpanConvertible KT>
std::string dsa_private_key_to_traditional_pem(dsa_params const& params, KT&& priv)
{
    const auto k = cipher_detail::as_byte_span(std::forward<KT>(priv));
    const auto y = dsa_public_key(params, k);
    auto der = ffc_detail::dsa_traditional(dsa_detail::view(params), ffc_detail::trimmed(y), ffc_detail::trimmed(k));
    std::string r = pem_encode("DSA PRIVATE KEY", der);
    std::fill(der.begin(), der.end(), static_cast<unsigned char>(0));
    return r;
}

// SubjectPublicKeyInfo (id-dsa with Dss-Parms, the INTEGER y)
template <SpanConvertible PT>
std::vector<unsigned char> dsa_public_key_to_der(dsa_params const& params, PT&& pub)
{
    const auto k = cipher_detail::as_byte_span(std::forward<PT>(pub));
    dsa_detail::public_value(dsa_detail::load(params), k);
    return ffc_detail::spki(ffc_detail::kind::dsa, dsa_detail::view(params), ffc_detail::trimmed(k));
}

template <SpanConvertible PT>
std::string dsa_public_key_to_pem(dsa_params const& params, PT&& pub)
{
    return pem_encode("PUBLIC KEY", dsa_public_key_to_der(params, std::forward<PT>(pub)));
}

// a private key of PKCS#8 or the DSAPrivateKey of OpenSSL, with its parameters and its public key
template <SpanConvertible DT>
dsa_key dsa_private_key_from_der(DT&& der)
{
    key_info info = read_private_key(cipher_detail::as_byte_span(std::forward<DT>(der)));
    if (info.algorithm != "dsa") dsa_detail::fail("the key is of another type (" + info.algorithm + ")");
    dsa_key k;
    k.params = dsa_params_from_der(info.parameters);
    k.private_key = info.private_key;
    const auto y = dsa_public_key(k.params, k.private_key);
    if (!info.public_key.empty() && info.public_key != y) dsa_detail::fail("the public key does not match the private key");
    k.public_key = y;
    return k;
}

// the first "PRIVATE KEY" or "DSA PRIVATE KEY" block
inline dsa_key dsa_private_key_from_pem(std::string_view pem)
{
    for (auto& b : pem_decode_all(pem)) {
        if (b.label == "PRIVATE KEY" || b.label == "DSA PRIVATE KEY") {
            auto k = dsa_private_key_from_der(b.data);
            std::fill(b.data.begin(), b.data.end(), static_cast<unsigned char>(0));
            return k;
        }
        std::fill(b.data.begin(), b.data.end(), static_cast<unsigned char>(0));
    }
    dsa_detail::fail("no PRIVATE KEY block in the PEM text");
}

template <SpanConvertible DT>
dsa_key dsa_public_key_from_der(DT&& der)
{
    key_info info = read_public_key(cipher_detail::as_byte_span(std::forward<DT>(der)));
    if (info.algorithm != "dsa") dsa_detail::fail("the key is of another type (" + info.algorithm + ")");
    dsa_key k;
    k.params = dsa_params_from_der(info.parameters);
    dsa_detail::public_value(dsa_detail::load(k.params), info.public_key);
    k.public_key = info.public_key;
    return k;
}

inline dsa_key dsa_public_key_from_pem(std::string_view pem) { return dsa_public_key_from_der(pem_decode(pem, "PUBLIC KEY")); }

}
