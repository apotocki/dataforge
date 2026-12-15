/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// crypto_box of NaCl / libsodium (crypto_box_curve25519xsalsa20poly1305): public-key authenticated encryption
// with X25519, HSalsa20 and the secretbox XSalsa20-Poly1305; and the sealed boxes (crypto_box_seal). C++20.
//
//     auto sk = x25519_generate_private_key();                  // or crypto_box_seed_keypair(seed)
//     auto pk = x25519_public_key(sk);
//     auto c = crypto_box_easy(message, nonce24, bob_pk, alice_sk);    // tag || ciphertext (16 + n bytes)
//     auto m = crypto_box_open_easy(c, nonce24, alice_pk, bob_sk);    // throws if it does not verify
//     auto k = crypto_box_beforenm(bob_pk, alice_sk);           // the shared key (the same for both): then
//     int8 | xsalsa20_poly1305(k, nonce24) / int8                // the same box as a stream (crypto_box_easy_afternm)
//     auto s = crypto_box_seal(message, bob_pk);                // anonymous: epk || box (48 + n bytes)
//     auto m2 = crypto_box_seal_open(s, bob_pk, bob_sk);
//
// The shared key is HSalsa20(X25519(sk, pk), 0^16). A sealed box uses an ephemeral key pair and the nonce
// BLAKE2b-192(epk || pk). The nonce of crypto_box must never repeat for a pair of keys. A message that does not
// verify throws std::runtime_error ("crypto_box: authentication failed"); wrong sizes std::invalid_argument; an
// all-zero X25519 secret std::runtime_error. Not constant-time.

#include <array>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

#include "curve25519.hpp"
#include "../ciphers/salsa20.hpp"
#include "../detail/hashes/argon2.hpp"     // argon2_detail::blake2b
#include "../detail/hashes/hmac.hpp"       // take_digest
#include "../hashes/sha2.hpp"

namespace dataforge {

namespace crypto_box_detail {

using bytes = std::vector<unsigned char>;
using cspan = std::span<const unsigned char>;

struct box_key
{
    cspan key, nonce;
};

inline void check_nonce(cspan nonce)
{
    if (nonce.size() != 24) throw std::invalid_argument("crypto_box: wrong nonce size, 24 bytes expected");
}

inline bytes seal_box(cspan k, cspan nonce, cspan m)
{
    xsalsa20_poly1305_policy p;
    p.init(box_key{ k, nonce });
    bytes d(m.begin(), m.end());
    if (const char* err = p.encrypt(d); err) throw std::runtime_error(std::string("crypto_box: ") + err);
    return d;
}

inline bytes open_box(cspan k, cspan nonce, cspan c)
{
    if (c.size() < 16) throw std::invalid_argument("crypto_box: the box is shorter than its tag (16 bytes)");
    xsalsa20_poly1305_policy p;
    p.init(box_key{ k, nonce });
    bytes d(c.begin(), c.end());
    if (const char* err = p.decrypt(d); err) throw std::runtime_error(std::string("crypto_box: ") + err);
    return d;
}

// BLAKE2b-192(epk || pk)
inline std::array<unsigned char, 24> seal_nonce(cspan epk, cspan pk)
{
    argon2_detail::blake2b h{ 24 };
    h.update(epk.data(), epk.size());
    h.update(pk.data(), pk.size());
    std::array<unsigned char, 24> n;
    h.final(n.data());
    return n;
}

}

// the shared key of crypto_box: HSalsa20(X25519(sk, pk), 0^16)
template <SpanConvertible PT, SpanConvertible KT>
std::array<unsigned char, 32> crypto_box_beforenm(PT&& pk, KT&& sk)
{
    auto s = x25519(std::forward<KT>(sk), std::forward<PT>(pk));
    static constexpr unsigned char zero[16] = {};
    auto k = hsalsa20(s, std::span<const unsigned char>{ zero, 16 });
    std::fill(s.begin(), s.end(), static_cast<unsigned char>(0));
    return k;
}

// crypto_box_seed_keypair: the private key SHA-512(seed)[0 .. 32) of a 32-byte seed
template <SpanConvertible ST>
std::array<unsigned char, 32> crypto_box_seed_keypair(ST&& seed)
{
    const auto s = cipher_detail::as_byte_span(std::forward<ST>(seed));
    if (s.size() != 32) throw std::invalid_argument("crypto_box: wrong seed size, 32 bytes expected");
    sha2_detail::sha2_impl<sha2_type::sha512> h;
    h.input(s.data(), s.size());
    unsigned char d[64];
    hmac_detail::take_digest(h, d);
    std::array<unsigned char, 32> sk;
    std::copy(d, d + 32, sk.begin());
    std::fill(d, d + 64, static_cast<unsigned char>(0));
    return sk;
}

// crypto_box_easy: tag || ciphertext
template <SpanConvertible MT, SpanConvertible NT, SpanConvertible PT, SpanConvertible KT>
std::vector<unsigned char> crypto_box_easy(MT&& message, NT&& nonce, PT&& pk, KT&& sk)
{
    const auto n = cipher_detail::as_byte_span(std::forward<NT>(nonce));
    crypto_box_detail::check_nonce(n);
    auto k = crypto_box_beforenm(std::forward<PT>(pk), std::forward<KT>(sk));
    auto c = crypto_box_detail::seal_box(k, n, cipher_detail::as_byte_span(std::forward<MT>(message)));
    std::fill(k.begin(), k.end(), static_cast<unsigned char>(0));
    return c;
}

template <SpanConvertible CT, SpanConvertible NT, SpanConvertible PT, SpanConvertible KT>
std::vector<unsigned char> crypto_box_open_easy(CT&& box, NT&& nonce, PT&& pk, KT&& sk)
{
    const auto n = cipher_detail::as_byte_span(std::forward<NT>(nonce));
    crypto_box_detail::check_nonce(n);
    auto k = crypto_box_beforenm(std::forward<PT>(pk), std::forward<KT>(sk));
    struct wipe_t { std::array<unsigned char, 32>& k; ~wipe_t() { std::fill(k.begin(), k.end(), static_cast<unsigned char>(0)); } } w{ k };
    return crypto_box_detail::open_box(k, n, cipher_detail::as_byte_span(std::forward<CT>(box)));
}

// crypto_box_seal: an ephemeral key pair; epk || crypto_box_easy(message, BLAKE2b-192(epk || pk), pk, esk)
template <SpanConvertible MT, SpanConvertible PT>
std::vector<unsigned char> crypto_box_seal(MT&& message, PT&& pk, pubkey_random const& rng = {})
{
    const auto p = cipher_detail::as_byte_span(std::forward<PT>(pk));
    if (p.size() != 32) throw std::invalid_argument("x25519: wrong public key size, 32 bytes expected");
    auto esk = x25519_generate_private_key(rng);
    const auto epk = x25519_public_key(esk);
    const auto nonce = crypto_box_detail::seal_nonce(epk, p);
    auto box = crypto_box_easy(std::forward<MT>(message), nonce, p, esk);
    std::fill(esk.begin(), esk.end(), static_cast<unsigned char>(0));
    std::vector<unsigned char> o(epk.begin(), epk.end());
    o.insert(o.end(), box.begin(), box.end());
    return o;
}

template <SpanConvertible CT, SpanConvertible PT, SpanConvertible KT>
std::vector<unsigned char> crypto_box_seal_open(CT&& sealed, PT&& pk, KT&& sk)
{
    const auto c = cipher_detail::as_byte_span(std::forward<CT>(sealed));
    const auto p = cipher_detail::as_byte_span(std::forward<PT>(pk));
    if (c.size() < 48) throw std::invalid_argument("crypto_box: the sealed box is shorter than 48 bytes");
    const auto epk = c.first(32);
    const auto nonce = crypto_box_detail::seal_nonce(epk, p);
    return crypto_box_open_easy(c.subspan(32), nonce, epk, std::forward<KT>(sk));
}

}
