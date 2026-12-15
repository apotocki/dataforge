/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// X-Wing (draft-connolly-cfrg-xwing-kem-11): the hybrid KEM of X25519 and ML-KEM-768 with a SHA3-256 combiner.
// C++20.
//
//     auto sk = xwing_generate_private_key();               // the seed, 32 bytes
//     auto pk = xwing_public_key(sk);                       // pk_M || pk_X, 1216 bytes
//     auto [secret, ct] = xwing_encapsulate(pk);            // 32 bytes; ct_M || ct_X, 1120 bytes
//     auto secret2 = xwing_decapsulate(sk, ct);             // the same 32 bytes
//
// The private key is the 32-byte seed: SHAKE256(sk, 96 bytes) gives d || z of ML-KEM-768 and the X25519 key. The
// shared secret is SHA3-256(ss_M || ss_X || ct_X || pk_X || "\.//^\"). The encapsulation takes 64 random bytes,
// eseed: the first 32 for ML-KEM (m), the last 32 the ephemeral X25519 key. The ML-KEM encapsulation key is checked
// (FIPS 203 7.2); an all-zero X25519 secret throws std::runtime_error (the draft does not ask it). The key formats
// (the OID 1.3.6.1.4.1.62253.25722, the raw seed in PKCS#8, the raw key in SPKI) are in keys.hpp (`xwing_key`).
// Not constant-time.

#include <span>
#include <string>
#include <vector>

#include "curve25519.hpp"
#include "ml_kem.hpp"
#include "../detail/pubkey/keccak_xof.hpp"

namespace dataforge {

struct xwing_t
{
    static constexpr const char* name = "x-wing";
    static constexpr size_t private_key_size = 32, public_key_size = 1216, ciphertext_size = 1120, shared_secret_size = 32;
};
inline constexpr xwing_t xwing_key{};

struct xwing_encapsulation
{
    std::vector<unsigned char> shared_secret;
    std::vector<unsigned char> ciphertext;
};

namespace xwing_detail {

using bytes = std::vector<unsigned char>;
using cspan = std::span<const unsigned char>;

[[noreturn]] inline void fail(std::string const& what) { throw std::invalid_argument("x-wing: " + what); }

struct expanded_key
{
    bytes sk_m; // the ML-KEM-768 seed d || z
    bytes sk_x; // the X25519 private key
    bytes pk_m, pk_x;

    ~expanded_key()
    {
        std::fill(sk_m.begin(), sk_m.end(), static_cast<unsigned char>(0));
        std::fill(sk_x.begin(), sk_x.end(), static_cast<unsigned char>(0));
    }
};

inline expanded_key expand(cspan sk)
{
    if (sk.size() != xwing_t::private_key_size) fail("wrong private key size, 32 bytes expected");
    auto x = keccak_xof_detail::shake256();
    x.absorb(sk);
    bytes e = x.squeeze(96);
    expanded_key k;
    k.sk_m.assign(e.begin(), e.begin() + 64);
    k.sk_x.assign(e.begin() + 64, e.end());
    std::fill(e.begin(), e.end(), static_cast<unsigned char>(0));
    k.pk_m = ml_kem_public_key(ml_kem_768, k.sk_m);
    const auto px = x25519_public_key(k.sk_x);
    k.pk_x.assign(px.begin(), px.end());
    return k;
}

inline bytes combiner(cspan ss_m, cspan ss_x, cspan ct_x, cspan pk_x)
{
    static constexpr unsigned char label[6] = { 0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c };
    auto h = keccak_xof_detail::sha3_256();
    h.absorb(ss_m).absorb(ss_x).absorb(ct_x).absorb(pk_x).absorb(cspan{ label, 6 });
    return h.squeeze(32);
}

}

// a random seed
inline std::vector<unsigned char> xwing_generate_private_key(pubkey_random const& rng = {})
{
    std::vector<unsigned char> s(xwing_t::private_key_size);
    pubkey_detail::fill_random(rng, s.data(), s.size());
    return s;
}

template <SpanConvertible KT>
std::vector<unsigned char> xwing_public_key(KT&& priv)
{
    const auto k = xwing_detail::expand(cipher_detail::as_byte_span(std::forward<KT>(priv)));
    std::vector<unsigned char> pk = k.pk_m;
    pk.insert(pk.end(), k.pk_x.begin(), k.pk_x.end());
    return pk;
}

// EncapsulateDerand with eseed = 64 bytes of rng
template <SpanConvertible PT>
xwing_encapsulation xwing_encapsulate(PT&& pub, pubkey_random const& rng = {})
{
    const auto pk = cipher_detail::as_byte_span(std::forward<PT>(pub));
    if (pk.size() != xwing_t::public_key_size) xwing_detail::fail("wrong public key size, 1216 bytes expected");
    const auto pk_m = pk.first(1184), pk_x = pk.subspan(1184);
    std::vector<unsigned char> eseed(64);
    pubkey_detail::fill_random(rng, eseed.data(), eseed.size());
    const std::span<const unsigned char> ek_x = std::span{ eseed }.subspan(32);
    const auto ct_x = x25519_public_key(ek_x);
    const auto ss_x = x25519(ek_x, pk_x);
    auto m = ml_kem_encapsulate(ml_kem_768, pk_m, [&](unsigned char* p, size_t n) {
        std::copy(eseed.begin(), eseed.begin() + static_cast<std::ptrdiff_t>(std::min<size_t>(n, 32)), p);
    });
    xwing_encapsulation r;
    r.shared_secret = xwing_detail::combiner(m.shared_secret, ss_x, ct_x, pk_x);
    r.ciphertext = std::move(m.ciphertext);
    r.ciphertext.insert(r.ciphertext.end(), ct_x.begin(), ct_x.end());
    std::fill(eseed.begin(), eseed.end(), static_cast<unsigned char>(0));
    std::fill(m.shared_secret.begin(), m.shared_secret.end(), static_cast<unsigned char>(0));
    return r;
}

template <SpanConvertible KT, SpanConvertible CT>
std::vector<unsigned char> xwing_decapsulate(KT&& priv, CT&& ciphertext)
{
    const auto c = cipher_detail::as_byte_span(std::forward<CT>(ciphertext));
    if (c.size() != xwing_t::ciphertext_size) xwing_detail::fail("wrong ciphertext size, 1120 bytes expected");
    const auto k = xwing_detail::expand(cipher_detail::as_byte_span(std::forward<KT>(priv)));
    const auto ct_m = c.first(1088), ct_x = c.subspan(1088);
    auto ss_m = ml_kem_decapsulate(ml_kem_768, k.sk_m, ct_m);
    auto ss_x = x25519(k.sk_x, ct_x);
    auto ss = xwing_detail::combiner(ss_m, ss_x, ct_x, k.pk_x);
    std::fill(ss_m.begin(), ss_m.end(), static_cast<unsigned char>(0));
    std::fill(ss_x.begin(), ss_x.end(), static_cast<unsigned char>(0));
    return ss;
}

}
