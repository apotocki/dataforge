/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// Curve448: the key agreement X448 (RFC 7748) and the signatures Ed448, Ed448ph (RFC 8032), with a
// context of up to 255 bytes. Private keys: 56 bytes (X448), 57 bytes (Ed448); public keys: 56 and
// 57 bytes; signatures: 114 bytes.
//
//     auto a = x448_generate_private_key(), b = x448_generate_private_key();
//     auto s = x448(a, x448_public_key(b));                   // == x448(b, x448_public_key(a))
//
//     auto k = ed448_generate_private_key();
//     auto pub = ed448_public_key(k);
//     int8 | ed448_sign(k)                                    // R || S, 114 bytes
//     int8 | ed448_verify(pub, signature)                     // nothing; throws if wrong
//     int8 | ed448_sign(k, eddsa_variant::ph, "context"_bs)   // Ed448ph (SHAKE256 of the message)
//
// As curve25519.hpp otherwise (the cofactor is 4). Not constant-time: the arithmetic is written for
// correctness, not hardened against timing or other side channels.

#include "../detail/pubkey/eddsa.hpp"

namespace dataforge {

// a random private key for x448
inline std::array<unsigned char, 56> x448_generate_private_key(pubkey_random const& rng = {})
{
    std::array<unsigned char, 56> k;
    pubkey_detail::fill_random(rng, k.data(), k.size());
    return k;
}

// the public key: the u-coordinate of k 5
template <SpanConvertible KT>
std::array<unsigned char, 56> x448_public_key(KT&& priv)
{
    const auto k = cipher_detail::as_byte_span(std::forward<KT>(priv));
    if (k.size() != 56) throw std::invalid_argument("x448: wrong private key size, 56 bytes expected");
    unsigned char u[56] = { 5 };
    return eddsa_detail::x448<>(k, u);
}

// the shared secret with the peer's public key; std::runtime_error if it is zero (a public key of
// small order)
template <SpanConvertible KT, SpanConvertible PT>
std::array<unsigned char, 56> x448(KT&& priv, PT&& peer_public)
{
    const auto k = cipher_detail::as_byte_span(std::forward<KT>(priv));
    const auto u = cipher_detail::as_byte_span(std::forward<PT>(peer_public));
    if (k.size() != 56) throw std::invalid_argument("x448: wrong private key size, 56 bytes expected");
    if (u.size() != 56) throw std::invalid_argument("x448: wrong public key size, 56 bytes expected");
    auto s = eddsa_detail::x448<>(k, u);
    unsigned char acc = 0;
    for (auto x : s) acc |= x;
    if (!acc) throw std::runtime_error("x448: the shared secret is zero");
    return s;
}

// a random private key for ed448
inline std::array<unsigned char, 57> ed448_generate_private_key(pubkey_random const& rng = {})
{
    std::array<unsigned char, 57> k;
    pubkey_detail::fill_random(rng, k.data(), k.size());
    return k;
}

template <SpanConvertible KT>
std::array<unsigned char, 57> ed448_public_key(KT&& priv)
{
    return eddsa_detail::expand<eddsa_detail::ed448_traits>(cipher_detail::as_byte_span(std::forward<KT>(priv))).pub;
}

template <SpanConvertible KT>
auto ed448_sign(KT&& priv, eddsa_variant variant = eddsa_variant::pure, cbyte_span_t context = {})
{
    return eddsa_sign_qrk<eddsa_detail::ed448_traits>{ {}, cipher_detail::as_byte_span(std::forward<KT>(priv)), context, variant } / int8;
}

template <SpanConvertible PT, SpanConvertible ST>
auto ed448_verify(PT&& pub, ST&& signature, eddsa_variant variant = eddsa_variant::pure, cbyte_span_t context = {})
{
    return eddsa_verify_qrk<eddsa_detail::ed448_traits>{ {}, cipher_detail::as_byte_span(std::forward<PT>(pub)),
        cipher_detail::as_byte_span(std::forward<ST>(signature)), context, variant } / int8;
}

// the signature R || S, 114 bytes
template <SpanConvertible KT, SpanConvertible MT>
std::vector<unsigned char> ed448_sign_message(KT&& priv, MT&& msg, eddsa_variant variant = eddsa_variant::pure, cbyte_span_t context = {})
{
    using traits = eddsa_detail::ed448_traits;
    eddsa_detail::check_params<traits>(variant, context);
    return eddsa_detail::sign<traits>(eddsa_detail::expand<traits>(cipher_detail::as_byte_span(std::forward<KT>(priv))),
        variant, context, cipher_detail::as_byte_span(std::forward<MT>(msg)));
}

template <SpanConvertible PT, SpanConvertible MT, SpanConvertible ST>
bool ed448_verify_message(PT&& pub, MT&& msg, ST&& signature, eddsa_variant variant = eddsa_variant::pure, cbyte_span_t context = {})
{
    return eddsa_detail::verify<eddsa_detail::ed448_traits>(cipher_detail::as_byte_span(std::forward<PT>(pub)),
        cipher_detail::as_byte_span(std::forward<ST>(signature)), variant, context, cipher_detail::as_byte_span(std::forward<MT>(msg)));
}

}
