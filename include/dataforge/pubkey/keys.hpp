/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// The keys in the standard containers: PKCS#8 (RFC 5208, RFC 5958) for private keys,
// SubjectPublicKeyInfo (RFC 5280) for public keys, the ECPrivateKey of SEC 1 (RFC 5915), in DER or PEM.
// The key type is the first argument: x25519_key, x448_key, ed25519_key, ed448_key, sm2_key, rsa_key, a
// curve of ecdsa.hpp (ec_p256, ...) or of gost3410.hpp (gost_256_a, ...), a set of ML-KEM, ML-DSA or SLH-DSA
// (ml_kem_768, ml_dsa_65, slh_dsa_shake_128f, ...), a composite type of composite.hpp (mldsa65_ecdsa_p256_sha512,
// mlkem768_x25519_sha3_256, ...). The keys are in the form the functions of the type take and give (RSA: the
// RSAPrivateKey and RSAPublicKey of PKCS#1 in DER).
//
//     std::string pem = private_key_to_pem(ed25519_key, priv);       // "PRIVATE KEY"
//     auto priv = private_key_from_pem(ed25519_key, pem);            // throws if it is another key type
//     std::string pub_pem = public_key_to_pem(ec_p256, pub);         // "PUBLIC KEY"
//     auto der = ec_private_key_to_der(ec_p256, priv);               // SEC 1, "EC PRIVATE KEY" in PEM
//                                                                    // (OpenSSL 3 labels SM2 "SM2 PRIVATE KEY")
//     key_info k = read_private_key(der);                            // any type: k.algorithm == "p256"
//     std::string rsa_pem = rsa_private_key_to_pem(priv);            // PKCS#1, "RSA PRIVATE KEY"
//
// Written as OpenSSL 3 writes them: PKCS#8 version 0; the EC types with id-ecPublicKey and the OID of the
// named curve, the ECPrivateKey inside with the public key, without the curve (SEC 1: with it); SM2 as an
// EC curve (1.2.156.10197.1.301); RFC 8410 for X25519, X448, Ed25519, Ed448. GOST (RFC 9215): the
// parameter set and, for the 256-bit sets of CryptoPro, the Streebog-256 digest set; gost_256_b, _c, _d
// as CryptoPro-A, -B, -C (the TC26 B, C, D and XchA, XchB OIDs are read too); the private key as the
// little-endian bytes in the PKCS#8 OCTET STRING, as gost-engine writes it (read also: an OCTET STRING,
// an INTEGER, the masked keys). Read: version 0 and 1 (with the public key, checked against the private
// one); only named curves, not explicit parameters. RSA: rsaEncryption with NULL parameters; read also the
// bare RSAPrivateKey and RSAPublicKey of PKCS#1 ("RSA PRIVATE KEY", "RSA PUBLIC KEY"), not the multi-prime
// keys nor the RSASSA-PSS key type. Wrong or other keys throw std::invalid_argument. The keys are not
// encrypted here: see encrypted_key.hpp. With the type known at run time (by key_info::algorithm): any_key.hpp.

#include <string>
#include <string_view>
#include <vector>

#include "../detail/pubkey/keys.hpp"
#include "pem.hpp"

namespace dataforge {

// PKCS#8 PrivateKeyInfo
template <keys_detail::KeyType TagT, SpanConvertible KT>
std::vector<unsigned char> private_key_to_der(TagT const&, KT&& priv)
{
    return keys_detail::to_pkcs8<TagT>(cipher_detail::as_byte_span(std::forward<KT>(priv)));
}

template <keys_detail::KeyType TagT, SpanConvertible KT>
std::string private_key_to_pem(TagT const& tag, KT&& priv)
{
    auto der = private_key_to_der(tag, std::forward<KT>(priv));
    std::string r = pem_encode("PRIVATE KEY", der);
    ecdsa_detail::wipe(der.data(), der.size());
    return r;
}

// SubjectPublicKeyInfo
template <keys_detail::KeyType TagT, SpanConvertible PT>
std::vector<unsigned char> public_key_to_der(TagT const&, PT&& pub)
{
    return keys_detail::to_spki<TagT>(cipher_detail::as_byte_span(std::forward<PT>(pub)));
}

template <keys_detail::KeyType TagT, SpanConvertible PT>
std::string public_key_to_pem(TagT const& tag, PT&& pub)
{
    return pem_encode("PUBLIC KEY", public_key_to_der(tag, std::forward<PT>(pub)));
}

// ECPrivateKey of SEC 1 with the curve and the public key (the EC types and SM2)
template <keys_detail::EcKeyType TagT, SpanConvertible KT>
std::vector<unsigned char> ec_private_key_to_der(TagT const&, KT&& priv)
{
    return keys_detail::key_traits<TagT>::ec_private_key(cipher_detail::as_byte_span(std::forward<KT>(priv)), true);
}

template <keys_detail::EcKeyType TagT, SpanConvertible KT>
std::string ec_private_key_to_pem(TagT const& tag, KT&& priv)
{
    auto der = ec_private_key_to_der(tag, std::forward<KT>(priv));
    std::string r = pem_encode("EC PRIVATE KEY", der);
    ecdsa_detail::wipe(der.data(), der.size());
    return r;
}

// PKCS#1: the RSA keys are the DER of RSAPrivateKey and RSAPublicKey already; these give their PEM
template <SpanConvertible KT>
std::string rsa_private_key_to_pem(KT&& priv)
{
    const auto k = cipher_detail::as_byte_span(std::forward<KT>(priv));
    keys_detail::key_traits<rsa_key_t>::view(k);
    return pem_encode("RSA PRIVATE KEY", k);
}

template <SpanConvertible PT>
std::string rsa_public_key_to_pem(PT&& pub)
{
    const auto k = cipher_detail::as_byte_span(std::forward<PT>(pub));
    keys_detail::key_traits<rsa_key_t>::public_bits(k);
    return pem_encode("RSA PUBLIC KEY", k);
}

// the private key of PKCS#8 (the EC types: also of an ECPrivateKey; RSA: of an RSAPrivateKey)
template <keys_detail::KeyType TagT, SpanConvertible DT>
std::vector<unsigned char> private_key_from_der(TagT const&, DT&& der)
{
    auto p = keys_detail::from_private_der<TagT>(cipher_detail::as_byte_span(std::forward<DT>(der)));
    return std::move(p.key);
}

// the first "PRIVATE KEY" block (the EC types: or "EC PRIVATE KEY"; SM2: or "SM2 PRIVATE KEY", as OpenSSL 3;
// RSA: or "RSA PRIVATE KEY")
template <keys_detail::KeyType TagT>
std::vector<unsigned char> private_key_from_pem(TagT const& tag, std::string_view pem)
{
    for (auto& b : pem_decode_all(pem)) {
        const bool ours = b.label == "PRIVATE KEY" || (keys_detail::EcKeyType<TagT> && b.label == "EC PRIVATE KEY") ||
            (std::is_same_v<TagT, sm2_key_t> && b.label == "SM2 PRIVATE KEY") ||
            (std::is_same_v<TagT, rsa_key_t> && b.label == "RSA PRIVATE KEY");
        if (ours) {
            auto r = private_key_from_der(tag, b.data);
            ecdsa_detail::wipe(b.data.data(), b.data.size());
            return r;
        }
        ecdsa_detail::wipe(b.data.data(), b.data.size());
    }
    keys_detail::fail<TagT>("no PRIVATE KEY block in the PEM text");
}

template <keys_detail::KeyType TagT, SpanConvertible DT>
std::vector<unsigned char> public_key_from_der(TagT const&, DT&& der)
{
    return keys_detail::from_public_der<TagT>(cipher_detail::as_byte_span(std::forward<DT>(der)));
}

// the first "PUBLIC KEY" block (RSA: or "RSA PUBLIC KEY")
template <keys_detail::KeyType TagT>
std::vector<unsigned char> public_key_from_pem(TagT const& tag, std::string_view pem)
{
    if constexpr (std::is_same_v<TagT, rsa_key_t>) {
        for (auto& b : pem_decode_all(pem)) {
            if (b.label == "PUBLIC KEY" || b.label == "RSA PUBLIC KEY") return public_key_from_der(tag, b.data);
        }
        keys_detail::fail<TagT>("no PUBLIC KEY block in the PEM text");
    } else {
        return public_key_from_der(tag, pem_decode(pem, "PUBLIC KEY"));
    }
}

// a private key of any of the types: PKCS#8, an ECPrivateKey that names its curve, or an RSAPrivateKey
template <SpanConvertible DT>
key_info read_private_key(DT&& der)
{
    return keys_detail::read_private(cipher_detail::as_byte_span(std::forward<DT>(der)));
}

// a public key of any of the types (SubjectPublicKeyInfo), or an RSAPublicKey
template <SpanConvertible DT>
key_info read_public_key(DT&& der)
{
    return keys_detail::read_public(cipher_detail::as_byte_span(std::forward<DT>(der)));
}

}
