/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// Finite field Diffie-Hellman (PKCS#3, SP 800-56A) over the groups of RFC 7919 or other domain parameters. Needs
// C++23 and numetron, as rsa.hpp. The domain parameters are given to every function; the keys are big-endian, the
// public key and the shared secret the size of p.
//
//     auto params = dh_group_params(dh_group::ffdhe3072);     // p, g = 2, q = (p - 1) / 2
//     auto x = dh_generate_private_key(params);               // 275 bits for ffdhe3072 (RFC 7919 5.2)
//     auto y = dh_public_key(params, x);
//     auto z = dh_shared_secret(params, x, peer_y);           // the size of p; hash it (HKDF) before use as a key
//     std::string pem = dh_private_key_to_pem(params, x);     // PKCS#8; also SubjectPublicKeyInfo, "DH PARAMETERS"
//
// The peer's public key is checked: 2 <= y <= p - 2 and, when q is known (given, or the group of RFC 7919 that p
// is), y^q = 1. Written as OpenSSL 3 writes them: dhKeyAgreement (PKCS#3: p, g, the privateValueLength if given)
// for the parameters without q or with q = (p - 1) / 2, dhpublicnumber (X9.42: p, g, q) for the others. Wrong
// parameters or keys throw std::invalid_argument. Not constant-time.

#if (defined(_MSVC_LANG) ? _MSVC_LANG : __cplusplus) <= 202002L
#   error "dataforge/pubkey/dh.hpp needs C++23 (it computes with numetron)"
#endif

#include <string>
#include <string_view>
#include <vector>

#include "../ciphers/modes.hpp" // cipher_detail::as_byte_span
#include "../detail/pubkey/dh.hpp"
#include "keys.hpp"
#include "pem.hpp"

namespace dataforge {

// the parameters of a group of RFC 7919, with q
inline dh_params dh_group_params(dh_group group)
{
    dh_params d;
    d.p = dh_detail::from_hex(dh_detail::groups[static_cast<size_t>(group)].p_hex);
    d.g = { 2 };
    d.q = bigint_detail::to_bytes((bigint_detail::to_int(d.p) - 1) >> 1u);
    return d;
}

inline std::vector<unsigned char> dh_generate_private_key(dh_params const& params, pubkey_random const& rng = {})
{
    return bigint_detail::to_bytes(dh_detail::generate(dh_detail::load(params), rng));
}

// y = g^x mod p, the size of p
template <SpanConvertible KT>
std::vector<unsigned char> dh_public_key(dh_params const& params, KT&& priv)
{
    const auto m = dh_detail::load(params);
    const auto x = dh_detail::private_value(m, cipher_detail::as_byte_span(std::forward<KT>(priv)));
    return bigint_detail::to_bytes(numetron::powm(m.g, x, m.p), m.pbytes);
}

// whether a public key is valid for the parameters
template <SpanConvertible PT>
bool dh_check_public_key(dh_params const& params, PT&& pub)
{
    const auto m = dh_detail::load(params);
    try {
        dh_detail::public_value(m, cipher_detail::as_byte_span(std::forward<PT>(pub)));
        return true;
    } catch (std::invalid_argument const&) {
        return false;
    }
}

// the shared secret (y_peer)^x mod p, the size of p (the leading zeros kept)
template <SpanConvertible KT, SpanConvertible PT>
std::vector<unsigned char> dh_shared_secret(dh_params const& params, KT&& priv, PT&& peer_public)
{
    const auto m = dh_detail::load(params);
    const auto x = dh_detail::private_value(m, cipher_detail::as_byte_span(std::forward<KT>(priv)));
    const auto y = dh_detail::public_value(m, cipher_detail::as_byte_span(std::forward<PT>(peer_public)));
    return dh_detail::shared(m, x, y);
}

// the formats

// DHParameter of PKCS#3 ("DH PARAMETERS") or DomainParameters of X9.42 ("X9.42 DH PARAMETERS"), as kind_of says
inline std::vector<unsigned char> dh_params_to_der(dh_params const& params)
{
    const auto k = dh_detail::kind_of(params);
    dh_detail::load(params);
    return ffc_detail::params_der(k, dh_detail::written(params, k));
}

inline std::string dh_params_to_pem(dh_params const& params)
{
    return pem_encode(dh_detail::kind_of(params) == ffc_detail::kind::dh ? "DH PARAMETERS" : "X9.42 DH PARAMETERS", dh_params_to_der(params));
}

// x942: DomainParameters of X9.42 (p, g, q), otherwise DHParameter of PKCS#3 (p, g, privateValueLength)
template <SpanConvertible DT>
dh_params dh_params_from_der(DT&& der, bool x942 = false)
{
    ffc_detail::params_view v;
    const auto k = x942 ? ffc_detail::kind::dhx : ffc_detail::kind::dh;
    if (!ffc_detail::parse_params_der(k, cipher_detail::as_byte_span(std::forward<DT>(der)), v))
        dh_detail::fail(x942 ? "wrong DomainParameters" : "wrong DHParameter");
    auto d = dh_detail::from_view(v);
    dh_detail::load(d);
    return d;
}

// the first "DH PARAMETERS" or "X9.42 DH PARAMETERS" block
inline dh_params dh_params_from_pem(std::string_view pem)
{
    for (auto& b : pem_decode_all(pem)) {
        if (b.label == "DH PARAMETERS") return dh_params_from_der(b.data);
        if (b.label == "X9.42 DH PARAMETERS") return dh_params_from_der(b.data, true);
    }
    dh_detail::fail("no DH PARAMETERS block in the PEM text");
}

// PKCS#8 (dhKeyAgreement or dhpublicnumber with the parameters, the INTEGER x)
template <SpanConvertible KT>
std::vector<unsigned char> dh_private_key_to_der(dh_params const& params, KT&& priv)
{
    const auto k = cipher_detail::as_byte_span(std::forward<KT>(priv));
    dh_detail::private_value(dh_detail::load(params), k);
    const auto kind = dh_detail::kind_of(params);
    auto v = dh_detail::written(params, kind);
    v.length = 0; // the keys carry no privateValueLength (as OpenSSL writes them)
    return ffc_detail::pkcs8(kind, v, ffc_detail::trimmed(k));
}

template <SpanConvertible KT>
std::string dh_private_key_to_pem(dh_params const& params, KT&& priv)
{
    auto der = dh_private_key_to_der(params, std::forward<KT>(priv));
    std::string r = pem_encode("PRIVATE KEY", der);
    std::fill(der.begin(), der.end(), static_cast<unsigned char>(0));
    return r;
}

// SubjectPublicKeyInfo (the INTEGER y)
template <SpanConvertible PT>
std::vector<unsigned char> dh_public_key_to_der(dh_params const& params, PT&& pub)
{
    const auto k = cipher_detail::as_byte_span(std::forward<PT>(pub));
    dh_detail::public_value(dh_detail::load(params), k);
    const auto kind = dh_detail::kind_of(params);
    auto v = dh_detail::written(params, kind);
    v.length = 0; // the keys carry no privateValueLength (as OpenSSL writes them)
    return ffc_detail::spki(kind, v, ffc_detail::trimmed(k));
}

template <SpanConvertible PT>
std::string dh_public_key_to_pem(dh_params const& params, PT&& pub)
{
    return pem_encode("PUBLIC KEY", dh_public_key_to_der(params, std::forward<PT>(pub)));
}

// a private key of PKCS#8 with its parameters (q of a group of RFC 7919 filled in) and its public key
template <SpanConvertible DT>
dh_key dh_private_key_from_der(DT&& der)
{
    key_info info = read_private_key(cipher_detail::as_byte_span(std::forward<DT>(der)));
    if (info.algorithm != "dh" && info.algorithm != "dhx") dh_detail::fail("the key is of another type (" + info.algorithm + ")");
    dh_key k;
    k.params = dh_params_from_der(info.parameters, info.algorithm == "dhx");
    const auto m = dh_detail::load(k.params);
    if (k.params.q.empty() && m.q != 0) k.params.q = bigint_detail::to_bytes(m.q);
    k.private_key = info.private_key;
    k.public_key = dh_public_key(k.params, k.private_key);
    if (!info.public_key.empty() && info.public_key != k.public_key) dh_detail::fail("the public key does not match the private key");
    return k;
}

inline dh_key dh_private_key_from_pem(std::string_view pem)
{
    auto der = pem_decode(pem, "PRIVATE KEY");
    auto k = dh_private_key_from_der(der);
    std::fill(der.begin(), der.end(), static_cast<unsigned char>(0));
    return k;
}

template <SpanConvertible DT>
dh_key dh_public_key_from_der(DT&& der)
{
    key_info info = read_public_key(cipher_detail::as_byte_span(std::forward<DT>(der)));
    if (info.algorithm != "dh" && info.algorithm != "dhx") dh_detail::fail("the key is of another type (" + info.algorithm + ")");
    dh_key k;
    k.params = dh_params_from_der(info.parameters, info.algorithm == "dhx");
    const auto m = dh_detail::load(k.params);
    if (k.params.q.empty() && m.q != 0) k.params.q = bigint_detail::to_bytes(m.q);
    dh_detail::public_value(m, info.public_key);
    k.public_key = info.public_key;
    return k;
}

inline dh_key dh_public_key_from_pem(std::string_view pem) { return dh_public_key_from_der(pem_decode(pem, "PUBLIC KEY")); }

}
