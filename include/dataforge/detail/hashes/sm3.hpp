/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// SM3 (GB/T 32905-2016, ISO/IEC 10118-3:2018): a 256-bit Merkle-Damgard hash with the
// padding and the 64-byte block of SHA-256, big-endian words, 64 rounds.

#include <cstdint>
#include <cstring>
#include <span>

#include "../utility/digest_base.hpp"
#include "../utility/data_ops.hpp"

namespace dataforge::sm3_detail {

inline constexpr uint_least32_t init_values[8] = {
    0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600,
    0xa96f30bc, 0x163138aa, 0xe38dee4d, 0xb0fb0e4e
};

struct sm3_impl : digest_base<sm3_impl, 64>
{
    static constexpr size_t digest_length() { return 32; }
    static constexpr std::endian digest_endianness() { return std::endian::big; }
    static constexpr size_t input_length_size = 8;

    using word_type = uint_least32_t;
    using digest_word_type = word_type;
    static constexpr size_t digest_word_bit_count = 32;
    static constexpr size_t state_size = 8;

    sm3_impl() noexcept { std::memcpy(state_, init_values, sizeof(state_)); }

    void reset() noexcept
    {
        std::memcpy(state_, init_values, sizeof(state_));
        bit_count = 0;
    }

    void store_bit_count(void* dst) const noexcept { bit_count.store_as_big_endian(dst, 1); }

    std::span<digest_word_type, state_size> digest_span() noexcept { return state_; }

    void process_block(const void* msg) noexcept
    {
        word_type w[68];
        for (int j = 0; j < 16; ++j) {
            const auto* p = static_cast<const unsigned char*>(msg) + 4 * j;
            w[j] = (word_type{ p[0] } << 24) | (word_type{ p[1] } << 16) | (word_type{ p[2] } << 8) | p[3];
        }
        for (int j = 16; j < 68; ++j) {
            w[j] = p1(w[j - 16] ^ w[j - 9] ^ rotl(w[j - 3], 15)) ^ rotl(w[j - 13], 7) ^ w[j - 6];
        }

        word_type a = state_[0], b = state_[1], c = state_[2], d = state_[3];
        word_type e = state_[4], f = state_[5], g = state_[6], h = state_[7];

        for (int j = 0; j < 64; ++j) {
            const word_type t = j < 16 ? 0x79cc4519u : 0x7a879d8au;
            const word_type a12 = rotl(a, 12);
            const word_type ss1 = rotl(static_cast<word_type>(a12 + e + rotl(t, j % 32)), 7);
            const word_type ss2 = ss1 ^ a12;
            word_type ff, gg;
            if (j < 16) {
                ff = a ^ b ^ c;
                gg = e ^ f ^ g;
            } else {
                ff = (a & b) | (a & c) | (b & c);
                gg = (e & f) | (~e & g);
            }
            const word_type tt1 = static_cast<word_type>(ff + d + ss2 + (w[j] ^ w[j + 4]));
            const word_type tt2 = static_cast<word_type>(gg + h + ss1 + w[j]);
            d = c;
            c = rotl(b, 9);
            b = a;
            a = tt1;
            h = g;
            g = rotl(f, 19);
            f = e;
            e = p0(tt2);
        }

        state_[0] ^= a; state_[1] ^= b; state_[2] ^= c; state_[3] ^= d;
        state_[4] ^= e; state_[5] ^= f; state_[6] ^= g; state_[7] ^= h;
    }

private:
    static word_type rotl(word_type x, int n) noexcept
    {
        x &= 0xffffffffu;
        return n ? static_cast<word_type>(((x << n) | (x >> (32 - n))) & 0xffffffffu) : x;
    }
    static word_type p0(word_type x) noexcept { return x ^ rotl(x, 9) ^ rotl(x, 17); }
    static word_type p1(word_type x) noexcept { return x ^ rotl(x, 15) ^ rotl(x, 23); }

    word_type state_[state_size];
};

}
