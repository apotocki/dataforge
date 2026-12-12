/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// ECDSA (FIPS 186-5, SEC 1) and ECDH (SEC 1) over the curves ec_p256, ec_p384, ec_p521 (NIST),
// ec_secp256k1, ec_brainpool_p256r1, ec_brainpool_p384r1, ec_brainpool_p512r1 (RFC 5639). The
// curve is the first argument; the hash is any hash quark of the library.
//
//     auto priv = ec_generate_private_key(ec_p256);           // 32 bytes (the size of n), big-endian
//     auto pub = ec_public_key(ec_p256, priv);                // 04 || x || y (65 bytes); compressed: 33
//     int8 | ecdsa_sign(ec_p256, priv, sha256)                // DER: SEQUENCE { r, s }
//     int8 | ecdsa_sign(ec_p256, priv, sha256, ecdsa_signature_format::raw) // r || s, 64 bytes
//     int8 | ecdsa_verify(ec_p256, pub, signature, sha256)    // nothing; throws if wrong
//     auto secret = ecdh(ec_p256, priv, peer_pub);            // the x-coordinate, 32 bytes
//
// Also the functions ecdsa_sign_message, ecdsa_verify_message (-> bool), ecdsa_sign_digest and
// ecdsa_verify_digest (a digest computed elsewhere; the hash is still given to sign it, for the
// k of RFC 6979). The quarks hash the message as a stream. k is deterministic (RFC 6979: the same
// key and message give the same signature) unless a pubkey_random is given. Public keys are read
// as 04 || x || y, 02 / 03 || x (compressed) or x || y, and must be on the curve. The signature is not
// normalized to a low s (as Bitcoin wants); both s and n - s verify. Wrong keys throw
// std::invalid_argument. Not constant-time: the arithmetic is written for correctness, not hardened
// against timing or other side channels.

#include "../detail/pubkey/ecdsa.hpp"

namespace dataforge {

// a random private key in [1, n - 1], the size of n in bytes
template <typename TagT>
std::vector<unsigned char> ec_generate_private_key(TagT const&, pubkey_random const& rng = {})
{
    auto const& c = TagT::curve();
    std::vector<unsigned char> k(c.scalar_size());
    ecdsa_detail::random_scalar(c, rng).to_be(k.data(), k.size());
    return k;
}

// the public key d G: 04 || x || y, or 02 / 03 || x
template <typename TagT, SpanConvertible KT>
std::vector<unsigned char> ec_public_key(TagT const&, KT&& priv, bool compressed = false)
{
    auto const& c = TagT::curve();
    const auto d = ecdsa_detail::private_scalar<TagT>(c, cipher_detail::as_byte_span(std::forward<KT>(priv)));
    const auto p = c.to_affine(c.mul_base(d));
    std::vector<unsigned char> o(compressed ? c.coord_size() + 1 : 2 * c.coord_size() + 1);
    if (compressed) c.encode_compressed(o.data(), p);
    else c.encode(o.data(), p);
    return o;
}

// the shared secret of ECDH: the x-coordinate of d Q (the size of p in bytes); hash it before use as a key
template <typename TagT, SpanConvertible KT, SpanConvertible PT>
std::vector<unsigned char> ecdh(TagT const&, KT&& priv, PT&& peer_public)
{
    return ecdsa_detail::ecdh<TagT>(TagT::curve(), cipher_detail::as_byte_span(std::forward<KT>(priv)),
        cipher_detail::as_byte_span(std::forward<PT>(peer_public)));
}

template <typename TagT, SpanConvertible KT, typename HashT>
auto ecdsa_sign(TagT const&, KT&& priv, HashT const& hash, ecdsa_signature_format format = ecdsa_signature_format::der,
    pubkey_random rng = {})
{
    using hash_qrk_t = cvt_start_quark_t<HashT>;
    return ecdsa_sign_qrk<TagT, hash_qrk_t>{ {}, as_start(hash), cipher_detail::as_byte_span(std::forward<KT>(priv)), format, std::move(rng) } / int8;
}

template <typename TagT, SpanConvertible PT, SpanConvertible ST, typename HashT>
auto ecdsa_verify(TagT const&, PT&& pub, ST&& signature, HashT const& hash, ecdsa_signature_format format = ecdsa_signature_format::der)
{
    using hash_qrk_t = cvt_start_quark_t<HashT>;
    return ecdsa_verify_qrk<TagT, hash_qrk_t>{ {}, as_start(hash), cipher_detail::as_byte_span(std::forward<PT>(pub)),
        cipher_detail::as_byte_span(std::forward<ST>(signature)), format } / int8;
}

// the signature of a digest computed elsewhere; the hash gives the k of RFC 6979
template <typename TagT, SpanConvertible KT, SpanConvertible DT, typename HashT>
std::vector<unsigned char> ecdsa_sign_digest(TagT const&, KT&& priv, DT&& digest, HashT const& hash,
    ecdsa_signature_format format = ecdsa_signature_format::der, pubkey_random const& rng = {})
{
    auto const& c = TagT::curve();
    const auto d = ecdsa_detail::private_scalar<TagT>(c, cipher_detail::as_byte_span(std::forward<KT>(priv)));
    return ecdsa_detail::encode_signature(c, ecdsa_detail::sign_digest(c, as_start(hash), d,
        cipher_detail::as_byte_span(std::forward<DT>(digest)), rng), format);
}

template <typename TagT, SpanConvertible PT, SpanConvertible DT, SpanConvertible ST>
bool ecdsa_verify_digest(TagT const&, PT&& pub, DT&& digest, ST&& signature, ecdsa_signature_format format = ecdsa_signature_format::der)
{
    auto const& c = TagT::curve();
    const auto q = ecdsa_detail::public_point<TagT>(c, cipher_detail::as_byte_span(std::forward<PT>(pub)));
    ecdsa_detail::signature<std::remove_cvref_t<decltype(c)>> sig;
    if (!ecdsa_detail::decode_signature(c, cipher_detail::as_byte_span(std::forward<ST>(signature)), format, sig)) return false;
    return ecdsa_detail::verify_digest(c, q, cipher_detail::as_byte_span(std::forward<DT>(digest)), sig);
}

template <typename TagT, SpanConvertible KT, SpanConvertible MT, typename HashT>
std::vector<unsigned char> ecdsa_sign_message(TagT const& tag, KT&& priv, MT&& msg, HashT const& hash,
    ecdsa_signature_format format = ecdsa_signature_format::der, pubkey_random const& rng = {})
{
    ecdsa_detail::hasher<cvt_start_quark_t<HashT>> h{ as_start(hash) };
    const auto m = cipher_detail::as_byte_span(std::forward<MT>(msg));
    h.input(m.data(), m.size());
    return ecdsa_sign_digest(tag, std::forward<KT>(priv), h.digest(), hash, format, rng);
}

template <typename TagT, SpanConvertible PT, SpanConvertible MT, SpanConvertible ST, typename HashT>
bool ecdsa_verify_message(TagT const& tag, PT&& pub, MT&& msg, ST&& signature, HashT const& hash,
    ecdsa_signature_format format = ecdsa_signature_format::der)
{
    ecdsa_detail::hasher<cvt_start_quark_t<HashT>> h{ as_start(hash) };
    const auto m = cipher_detail::as_byte_span(std::forward<MT>(msg));
    h.input(m.data(), m.size());
    return ecdsa_verify_digest(tag, std::forward<PT>(pub), h.digest(), std::forward<ST>(signature), format);
}

}
