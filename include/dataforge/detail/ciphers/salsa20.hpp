/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// Salsa20 (D. J. Bernstein, "Salsa20 specification", 2005; eSTREAM), Salsa20/12 and Salsa20/8,
// HSalsa20 and XSalsa20 ("Extending the Salsa20 nonce", 2008).
//
// State: 16 32-bit little-endian words
//   0, 5, 10, 15  the constants: "expand 32-byte k" (a 32-byte key) or "expand 16-byte k"
//                 (a 16-byte key, used twice)
//   1..4, 11..14  the key
//   6, 7          the 8-byte nonce
//   8, 9          the 64-bit block counter
// Block: the state after the rounds (column round + row round pairs) plus the input state.
// HSalsa20(key, 16-byte nonce in words 6..9): the 20 rounds without the final addition;
// words 0, 5, 10, 15, 6, 7, 8, 9 are the subkey.
// XSalsa20(key, 24-byte nonce): Salsa20 with the key HSalsa20(key, nonce[0..16]) and the
// nonce nonce[16..24].

#include <array>
#include <cstdint>
#include <cstring>
#include <span>
#include <stdexcept>
#include <string>

#include "dataforge/ciphers/modes.hpp" // cipher_detail::as_byte_span
#include "poly1305.hpp" // load_le32, store_le32

namespace dataforge {

namespace salsa20_detail {

using poly1305_detail::load_le32;
using poly1305_detail::store_le32;

inline constexpr uint_least32_t sigma[4] = { 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574 }; // "expand 32-byte k"
inline constexpr uint_least32_t tau[4] = { 0x61707865, 0x3120646e, 0x79622d36, 0x6b206574 };   // "expand 16-byte k"

inline uint_least32_t rotl32(uint_least32_t v, int n) noexcept
{
    return ((v << n) | (v >> (32 - n))) & 0xffffffff;
}

inline void quarter_round(uint_least32_t* x, int a, int b, int c, int d) noexcept
{
    x[b] ^= rotl32((x[a] + x[d]) & 0xffffffff, 7);
    x[c] ^= rotl32((x[b] + x[a]) & 0xffffffff, 9);
    x[d] ^= rotl32((x[c] + x[b]) & 0xffffffff, 13);
    x[a] ^= rotl32((x[d] + x[c]) & 0xffffffff, 18);
}

// rounds: 20, 12 or 8
inline void rounds(uint_least32_t* x, unsigned int nrounds) noexcept
{
    for (unsigned int i = 0; i < nrounds; i += 2) {
        // columns
        quarter_round(x, 0, 4, 8, 12);
        quarter_round(x, 5, 9, 13, 1);
        quarter_round(x, 10, 14, 2, 6);
        quarter_round(x, 15, 3, 7, 11);
        // rows
        quarter_round(x, 0, 1, 2, 3);
        quarter_round(x, 5, 6, 7, 4);
        quarter_round(x, 10, 11, 8, 9);
        quarter_round(x, 15, 12, 13, 14);
    }
}

inline void block(const uint_least32_t* state, unsigned int nrounds, unsigned char* out) noexcept
{
    uint_least32_t x[16];
    std::memcpy(x, state, sizeof x);
    rounds(x, nrounds);
    for (int i = 0; i < 16; ++i) store_le32(out + 4 * i, (x[i] + state[i]) & 0xffffffff);
}

// the constants and the key (16 or 32 bytes) into the state
inline void setup_key(uint_least32_t* x, const unsigned char* key, size_t key_size) noexcept
{
    const uint_least32_t* c = key_size == 32 ? sigma : tau;
    const unsigned char* k2 = key_size == 32 ? key + 16 : key;
    x[0] = c[0]; x[5] = c[1]; x[10] = c[2]; x[15] = c[3];
    for (int i = 0; i < 4; ++i) {
        x[1 + i] = load_le32(key + 4 * i);
        x[11 + i] = load_le32(k2 + 4 * i);
    }
}

inline void hsalsa20(const unsigned char* key, const unsigned char* nonce16, unsigned char* subkey) noexcept
{
    uint_least32_t x[16];
    setup_key(x, key, 32);
    for (int i = 0; i < 4; ++i) x[6 + i] = load_le32(nonce16 + 4 * i);
    rounds(x, 20);
    static constexpr int idx[8] = { 0, 5, 10, 15, 6, 7, 8, 9 };
    for (int i = 0; i < 8; ++i) store_le32(subkey + 4 * i, x[idx[i]]);
}

}

// HSalsa20: a 32-byte subkey from a 32-byte key and a 16-byte nonce.
template <SpanConvertible KT, SpanConvertible NT>
std::array<unsigned char, 32> hsalsa20(KT&& key, NT&& nonce)
{
    auto k = cipher_detail::as_byte_span(std::forward<KT>(key));
    auto n = cipher_detail::as_byte_span(std::forward<NT>(nonce));
    if (k.size() != 32) throw std::invalid_argument("hsalsa20: wrong key size, 32 bytes expected");
    if (n.size() != 16) throw std::invalid_argument("hsalsa20: wrong nonce size, 16 bytes expected");
    std::array<unsigned char, 32> r;
    salsa20_detail::hsalsa20(k.data(), n.data(), r.data());
    return r;
}

// The keystream of Salsa20 / XSalsa20, a block at a time.
class salsa20_keystream
{
public:
    static constexpr size_t block_size = 64;
    static constexpr const char* reuse_error =
        "salsa20: nonce reuse, create a new quark with a fresh nonce to encrypt another message";

    // q.key, q.nonce, q.counter, q.rounds, q.extended
    template <typename QrkT>
    void init(QrkT const& q)
    {
        init(q.key, q.nonce, q.counter, q.rounds, q.extended);
    }

    // extended: XSalsa20 (a 32-byte key, a 24-byte nonce); otherwise a 16 or 32-byte key and an 8-byte nonce
    void init(std::span<const unsigned char> key, std::span<const unsigned char> nonce, uint_least64_t counter, unsigned int nrounds, bool extended)
    {
        using namespace salsa20_detail;
        if (nrounds != 20 && nrounds != 12 && nrounds != 8) {
            throw std::invalid_argument("salsa20: wrong number of rounds, 20, 12 or 8 expected");
        }
        unsigned char subkey[32];
        if (extended) {
            if (key.size() != 32) throw std::invalid_argument("xsalsa20: wrong key size, 32 bytes expected");
            if (nonce.size() != 24) throw std::invalid_argument("xsalsa20: wrong nonce size, 24 bytes expected");
            hsalsa20(key.data(), nonce.data(), subkey);
            key = std::span<const unsigned char>{ subkey, 32 };
            nonce = nonce.subspan(16);
        } else {
            if (key.size() != 32 && key.size() != 16) throw std::invalid_argument("salsa20: wrong key size, 32 or 16 bytes expected");
            if (nonce.size() != 8) throw std::invalid_argument("salsa20: wrong nonce size, 8 bytes expected");
        }
        setup_key(s_, key.data(), key.size());
        s_[6] = load_le32(nonce.data());
        s_[7] = load_le32(nonce.data() + 4);
        s_[8] = static_cast<uint_least32_t>(counter & 0xffffffff);
        s_[9] = static_cast<uint_least32_t>(counter >> 32);
        c0_[0] = s_[8];
        c0_[1] = s_[9];
        rounds_ = nrounds;
        exhausted_ = false;
        std::memset(subkey, 0, sizeof subkey);
    }

    void reset() noexcept
    {
        s_[8] = c0_[0];
        s_[9] = c0_[1];
        exhausted_ = false;
    }

    // the next 64 bytes of keystream; an error if the 64-bit block counter has wrapped
    const char* next_block(unsigned char* out) noexcept
    {
        if (exhausted_) return "salsa20: keystream exhausted, the block counter has wrapped";
        salsa20_detail::block(s_, rounds_, out);
        s_[8] = (s_[8] + 1) & 0xffffffff;
        if (!s_[8]) {
            s_[9] = (s_[9] + 1) & 0xffffffff;
            exhausted_ = !s_[9];
        }
        return nullptr;
    }

private:
    uint_least32_t s_[16];
    uint_least32_t c0_[2]; // the initial counter words
    unsigned int rounds_ = 20;
    bool exhausted_ = false;
};

}
