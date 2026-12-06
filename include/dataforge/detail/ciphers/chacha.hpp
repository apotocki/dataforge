/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// ChaCha20 (RFC 8439), HChaCha20 and XChaCha20 (draft-irtf-cfrg-xchacha-03).
//
// State: 16 32-bit little-endian words
//   0..3   "expand 32-byte k"
//   4..11  the key
//   12..15 the block counter and the nonce:
//          12-byte nonce (RFC 8439):        counter (32 bits) | nonce
//          8-byte nonce (the original one): counter (64 bits) | nonce
// Block: the state after 20 rounds (10 column + diagonal double rounds) plus the input state.
// HChaCha20(key, 16-byte nonce): the rounds over key | nonce, without the final addition;
// words 0..3 and 12..15 are the subkey.
// XChaCha20(key, 24-byte nonce): ChaCha20 with the key HChaCha20(key, nonce[0..16]) and the
// 12-byte nonce 0^4 | nonce[16..24].

#include <cstdint>
#include <cstring>
#include <span>
#include <stdexcept>

#include <array>
#include <string>

#include "dataforge/ciphers/modes.hpp" // cipher_detail::as_byte_span
#include "poly1305.hpp" // load_le32, store_le32

namespace dataforge {

namespace chacha_detail {

using poly1305_detail::load_le32;
using poly1305_detail::store_le32;

inline constexpr uint_least32_t sigma[4] = { 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574 };

inline uint_least32_t rotl32(uint_least32_t v, int n) noexcept
{
    return ((v << n) | (v >> (32 - n))) & 0xffffffff;
}

inline void quarter_round(uint_least32_t* x, int a, int b, int c, int d) noexcept
{
    x[a] = (x[a] + x[b]) & 0xffffffff; x[d] = rotl32(x[d] ^ x[a], 16);
    x[c] = (x[c] + x[d]) & 0xffffffff; x[b] = rotl32(x[b] ^ x[c], 12);
    x[a] = (x[a] + x[b]) & 0xffffffff; x[d] = rotl32(x[d] ^ x[a], 8);
    x[c] = (x[c] + x[d]) & 0xffffffff; x[b] = rotl32(x[b] ^ x[c], 7);
}

inline void rounds20(uint_least32_t* x) noexcept
{
    for (int i = 0; i < 10; ++i) {
        quarter_round(x, 0, 4, 8, 12);
        quarter_round(x, 1, 5, 9, 13);
        quarter_round(x, 2, 6, 10, 14);
        quarter_round(x, 3, 7, 11, 15);
        quarter_round(x, 0, 5, 10, 15);
        quarter_round(x, 1, 6, 11, 12);
        quarter_round(x, 2, 7, 8, 13);
        quarter_round(x, 3, 4, 9, 14);
    }
}

// 64 bytes of keystream for the state
inline void block(const uint_least32_t* state, unsigned char* out) noexcept
{
    uint_least32_t x[16];
    std::memcpy(x, state, sizeof x);
    rounds20(x);
    for (int i = 0; i < 16; ++i) store_le32(out + 4 * i, (x[i] + state[i]) & 0xffffffff);
}

inline void hchacha20(const unsigned char* key, const unsigned char* nonce16, unsigned char* subkey) noexcept
{
    uint_least32_t x[16];
    for (int i = 0; i < 4; ++i) x[i] = sigma[i];
    for (int i = 0; i < 8; ++i) x[4 + i] = load_le32(key + 4 * i);
    for (int i = 0; i < 4; ++i) x[12 + i] = load_le32(nonce16 + 4 * i);
    rounds20(x);
    for (int i = 0; i < 4; ++i) store_le32(subkey + 4 * i, x[i]);
    for (int i = 0; i < 4; ++i) store_le32(subkey + 16 + 4 * i, x[12 + i]);
}

}

// HChaCha20: a 32-byte subkey from a 32-byte key and a 16-byte nonce.
template <SpanConvertible KT, SpanConvertible NT>
std::array<unsigned char, 32> hchacha20(KT&& key, NT&& nonce)
{
    auto k = cipher_detail::as_byte_span(std::forward<KT>(key));
    auto n = cipher_detail::as_byte_span(std::forward<NT>(nonce));
    if (k.size() != 32) throw std::invalid_argument("hchacha20: wrong key size, 32 bytes expected");
    if (n.size() != 16) throw std::invalid_argument("hchacha20: wrong nonce size, 16 bytes expected");
    std::array<unsigned char, 32> r;
    chacha_detail::hchacha20(k.data(), n.data(), r.data());
    return r;
}

// The keystream of ChaCha20 / XChaCha20, a block at a time.
class chacha20_keystream
{
public:
    static constexpr size_t block_size = 64;
    static constexpr const char* reuse_error =
        "chacha20: nonce reuse, create a new quark with a fresh nonce to encrypt another message";

    // q.key, q.nonce, q.counter, q.extended
    template <typename QrkT>
    void init(QrkT const& q)
    {
        init(q.key, q.nonce, q.counter, q.extended);
    }

    // extended: XChaCha20, the nonce must be 24 bytes; otherwise 12 or 8 bytes
    void init(std::span<const unsigned char> key, std::span<const unsigned char> nonce, uint_least64_t counter, bool extended)
    {
        using namespace chacha_detail;
        const char* name = extended ? "xchacha20" : "chacha20";
        if (key.size() != 32) {
            throw std::invalid_argument(std::string{ name } + ": wrong key size, 32 bytes expected");
        }
        unsigned char subkey[32];
        if (extended) {
            if (nonce.size() != 24) throw std::invalid_argument("xchacha20: wrong nonce size, 24 bytes expected");
            hchacha20(key.data(), nonce.data(), subkey);
            key = std::span<const unsigned char>{ subkey, 32 };
        } else if (nonce.size() != 12 && nonce.size() != 8) {
            throw std::invalid_argument("chacha20: wrong nonce size, 12 or 8 bytes expected");
        }
        wide_counter_ = !extended && nonce.size() == 8;
        if (!wide_counter_ && counter > 0xffffffff) {
            throw std::invalid_argument(std::string{ name } + ": the initial block counter does not fit into 32 bits");
        }
        for (int i = 0; i < 4; ++i) s_[i] = sigma[i];
        for (int i = 0; i < 8; ++i) s_[4 + i] = load_le32(key.data() + 4 * i);
        s_[12] = static_cast<uint_least32_t>(counter & 0xffffffff);
        if (wide_counter_) {
            s_[13] = static_cast<uint_least32_t>(counter >> 32);
            s_[14] = load_le32(nonce.data());
            s_[15] = load_le32(nonce.data() + 4);
        } else if (extended) {
            s_[13] = 0;
            s_[14] = load_le32(nonce.data() + 16);
            s_[15] = load_le32(nonce.data() + 20);
        } else {
            for (int i = 0; i < 3; ++i) s_[13 + i] = load_le32(nonce.data() + 4 * i);
        }
        c0_[0] = s_[12];
        c0_[1] = s_[13];
        exhausted_ = false;
        std::memset(subkey, 0, sizeof subkey);
    }

    void reset() noexcept
    {
        s_[12] = c0_[0];
        s_[13] = c0_[1];
        exhausted_ = false;
    }

    // the next 64 bytes of keystream; an error if the block counter has wrapped
    const char* next_block(unsigned char* out) noexcept
    {
        if (exhausted_) return "chacha20: keystream exhausted, the block counter has wrapped";
        chacha_detail::block(s_, out);
        s_[12] = (s_[12] + 1) & 0xffffffff;
        if (!s_[12]) {
            if (wide_counter_) {
                s_[13] = (s_[13] + 1) & 0xffffffff;
                exhausted_ = !s_[13];
            } else {
                exhausted_ = true;
            }
        }
        return nullptr;
    }

private:
    uint_least32_t s_[16];
    uint_least32_t c0_[2];  // the initial counter words
    bool wide_counter_ = false;
    bool exhausted_ = false;
};

}
