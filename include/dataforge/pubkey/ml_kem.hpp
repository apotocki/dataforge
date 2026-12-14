/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// ML-KEM (FIPS 203): the key encapsulation of ml_kem_512, ml_kem_768, ml_kem_1024 (C++20; only SHA-3 and SHAKE).
//
//     auto priv = ml_kem_generate_private_key(ml_kem_768);       // the seed d || z, 64 bytes
//     auto pub = ml_kem_public_key(ml_kem_768, priv);            // the encapsulation key ek, 1184 bytes
//     auto [secret, ct] = ml_kem_encapsulate(ml_kem_768, pub);   // 32 bytes and the ciphertext (1088 bytes)
//     auto secret2 = ml_kem_decapsulate(ml_kem_768, priv, ct);   // the same 32 bytes
//
// A private key is taken as the seed (64 bytes; the form of the key formats and OpenSSL) or as the expanded
// decapsulation key dk of FIPS 203 (ml_kem_expanded_private_key gives it). The checks of FIPS 203 7.2 and 7.3
// are made: the modulus check of ek before an encapsulation, the hash check of dk and the size of the
// ciphertext before a decapsulation. A ciphertext that does not decrypt gives the implicit rejection value
// (a pseudo-random secret), not an error, as the standard says. Wrong keys throw std::invalid_argument. Not
// constant-time.

#include <vector>

#include "../ciphers/modes.hpp" // cipher_detail::as_byte_span
#include "../detail/pubkey/ml_kem.hpp"

namespace dataforge {

struct ml_kem_encapsulation
{
    std::vector<unsigned char> shared_secret; // 32 bytes
    std::vector<unsigned char> ciphertext;
};

// a random seed d || z
template <typename TagT>
std::vector<unsigned char> ml_kem_generate_private_key(TagT const&, pubkey_random const& rng = {})
{
    std::vector<unsigned char> s(TagT::seed_size);
    pubkey_detail::fill_random(rng, s.data(), s.size());
    return s;
}

// the expanded decapsulation key dk of a private key (the seed, or dk itself after its check)
template <typename TagT, SpanConvertible KT>
std::vector<unsigned char> ml_kem_expanded_private_key(TagT const&, KT&& priv)
{
    return ml_kem_detail::expanded<TagT>(cipher_detail::as_byte_span(std::forward<KT>(priv)));
}

// the encapsulation key ek
template <typename TagT, SpanConvertible KT>
std::vector<unsigned char> ml_kem_public_key(TagT const& tag, KT&& priv)
{
    const auto dk = ml_kem_expanded_private_key(tag, std::forward<KT>(priv));
    const auto ek = std::span{ dk }.subspan(384 * TagT::k, TagT::public_key_size);
    return std::vector<unsigned char>(ek.begin(), ek.end());
}

// the checks of FIPS 203 7.2 (ek: its size and the modulus check) and 7.3 (dk: its size and the hash check)
template <typename TagT, SpanConvertible PT>
bool ml_kem_check_public_key(TagT const&, PT&& pub)
{
    return ml_kem_detail::check_public<TagT>(cipher_detail::as_byte_span(std::forward<PT>(pub)));
}

template <typename TagT, SpanConvertible KT>
bool ml_kem_check_private_key(TagT const&, KT&& priv)
{
    const auto k = cipher_detail::as_byte_span(std::forward<KT>(priv));
    return k.size() == TagT::seed_size || ml_kem_detail::check_private<TagT>(k);
}

// a new shared secret and its ciphertext for the encapsulation key; m (32 bytes) from rng
template <typename TagT, SpanConvertible PT>
ml_kem_encapsulation ml_kem_encapsulate(TagT const&, PT&& pub, pubkey_random const& rng = {})
{
    const auto ek = cipher_detail::as_byte_span(std::forward<PT>(pub));
    if (ek.size() != TagT::public_key_size) ml_kem_detail::fail<TagT>("wrong public key size, " + std::to_string(TagT::public_key_size) + " bytes expected");
    if (!ml_kem_detail::check_public<TagT>(ek)) ml_kem_detail::fail<TagT>("wrong public key (the modulus check failed)");
    std::vector<unsigned char> m(32);
    pubkey_detail::fill_random(rng, m.data(), m.size());
    ml_kem_encapsulation r;
    ml_kem_detail::encaps<TagT>(ek, m, r.shared_secret, r.ciphertext);
    std::fill(m.begin(), m.end(), static_cast<unsigned char>(0));
    return r;
}

// the shared secret of the ciphertext (the implicit rejection value if it does not decrypt)
template <typename TagT, SpanConvertible KT, SpanConvertible CT>
std::vector<unsigned char> ml_kem_decapsulate(TagT const& tag, KT&& priv, CT&& ciphertext)
{
    const auto c = cipher_detail::as_byte_span(std::forward<CT>(ciphertext));
    if (c.size() != TagT::ciphertext_size) ml_kem_detail::fail<TagT>("wrong ciphertext size, " + std::to_string(TagT::ciphertext_size) + " bytes expected");
    auto dk = ml_kem_expanded_private_key(tag, std::forward<KT>(priv));
    auto k = ml_kem_detail::decaps<TagT>(dk, c);
    std::fill(dk.begin(), dk.end(), static_cast<unsigned char>(0));
    return k;
}

}
