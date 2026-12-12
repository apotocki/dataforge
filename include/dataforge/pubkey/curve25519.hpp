/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// Curve25519: the key agreement X25519 (RFC 7748) and the signatures Ed25519, Ed25519ctx, Ed25519ph
// (RFC 8032). Keys are bytes: 32-byte private keys (random bytes), 32-byte public keys.
//
//     auto a = x25519_generate_private_key(), b = x25519_generate_private_key();
//     auto pa = x25519_public_key(a), pb = x25519_public_key(b);
//     auto s = x25519(a, pb);                                 // == x25519(b, pa), 32 bytes
//
//     auto k = ed25519_generate_private_key();
//     auto pub = ed25519_public_key(k);
//     int8 | ed25519_sign(k)                                  // R || S, 64 bytes
//     int8 | ed25519_verify(pub, signature)                   // nothing; throws if wrong
//     int8 | ed25519_sign(k, eddsa_variant::ctx, "context"_bs) // Ed25519ctx; ::ph for Ed25519ph
//
// Also the functions ed25519_sign_message, ed25519_verify_message (-> bool). The signature quark
// collects the message (EdDSA reads it twice; Ed25519ph does not need to, but is collected too), the
// verification hashes it as a stream. The verification is the cofactored one of RFC 8032
// ([8][S]B = [8]R + [8][k]A) and rejects S >= L and non-canonical points. Wrong key sizes throw
// std::invalid_argument. Not constant-time: the arithmetic is written for correctness, not
// hardened against timing or other side channels.

#include "../detail/pubkey/eddsa.hpp"

namespace dataforge {

// a random private key for x25519
inline std::array<unsigned char, 32> x25519_generate_private_key(pubkey_random const& rng = {})
{
    std::array<unsigned char, 32> k;
    pubkey_detail::fill_random(rng, k.data(), k.size());
    return k;
}

// the public key: the u-coordinate of k 9
template <SpanConvertible KT>
std::array<unsigned char, 32> x25519_public_key(KT&& priv)
{
    const auto k = cipher_detail::as_byte_span(std::forward<KT>(priv));
    if (k.size() != 32) throw std::invalid_argument("x25519: wrong private key size, 32 bytes expected");
    unsigned char u[32] = { 9 };
    return eddsa_detail::x25519<>(k, u);
}

// the shared secret with the peer's public key; std::runtime_error if it is zero (a public key of
// small order)
template <SpanConvertible KT, SpanConvertible PT>
std::array<unsigned char, 32> x25519(KT&& priv, PT&& peer_public)
{
    const auto k = cipher_detail::as_byte_span(std::forward<KT>(priv));
    const auto u = cipher_detail::as_byte_span(std::forward<PT>(peer_public));
    if (k.size() != 32) throw std::invalid_argument("x25519: wrong private key size, 32 bytes expected");
    if (u.size() != 32) throw std::invalid_argument("x25519: wrong public key size, 32 bytes expected");
    auto s = eddsa_detail::x25519<>(k, u);
    unsigned char acc = 0;
    for (auto x : s) acc |= x;
    if (!acc) throw std::runtime_error("x25519: the shared secret is zero");
    return s;
}

// a random private key for ed25519
inline std::array<unsigned char, 32> ed25519_generate_private_key(pubkey_random const& rng = {})
{
    std::array<unsigned char, 32> k;
    pubkey_detail::fill_random(rng, k.data(), k.size());
    return k;
}

template <SpanConvertible KT>
std::array<unsigned char, 32> ed25519_public_key(KT&& priv)
{
    return eddsa_detail::expand<eddsa_detail::ed25519_traits>(cipher_detail::as_byte_span(std::forward<KT>(priv))).pub;
}

template <SpanConvertible KT>
auto ed25519_sign(KT&& priv, eddsa_variant variant = eddsa_variant::pure, cbyte_span_t context = {})
{
    return eddsa_sign_qrk<eddsa_detail::ed25519_traits>{ {}, cipher_detail::as_byte_span(std::forward<KT>(priv)), context, variant } / int8;
}

template <SpanConvertible PT, SpanConvertible ST>
auto ed25519_verify(PT&& pub, ST&& signature, eddsa_variant variant = eddsa_variant::pure, cbyte_span_t context = {})
{
    return eddsa_verify_qrk<eddsa_detail::ed25519_traits>{ {}, cipher_detail::as_byte_span(std::forward<PT>(pub)),
        cipher_detail::as_byte_span(std::forward<ST>(signature)), context, variant } / int8;
}

// the signature R || S, 64 bytes
template <SpanConvertible KT, SpanConvertible MT>
std::vector<unsigned char> ed25519_sign_message(KT&& priv, MT&& msg, eddsa_variant variant = eddsa_variant::pure, cbyte_span_t context = {})
{
    using traits = eddsa_detail::ed25519_traits;
    eddsa_detail::check_params<traits>(variant, context);
    return eddsa_detail::sign<traits>(eddsa_detail::expand<traits>(cipher_detail::as_byte_span(std::forward<KT>(priv))),
        variant, context, cipher_detail::as_byte_span(std::forward<MT>(msg)));
}

template <SpanConvertible PT, SpanConvertible MT, SpanConvertible ST>
bool ed25519_verify_message(PT&& pub, MT&& msg, ST&& signature, eddsa_variant variant = eddsa_variant::pure, cbyte_span_t context = {})
{
    return eddsa_detail::verify<eddsa_detail::ed25519_traits>(cipher_detail::as_byte_span(std::forward<PT>(pub)),
        cipher_detail::as_byte_span(std::forward<ST>(signature)), variant, context, cipher_detail::as_byte_span(std::forward<MT>(msg)));
}

}
