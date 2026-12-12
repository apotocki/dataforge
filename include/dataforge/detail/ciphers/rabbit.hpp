/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// Rabbit (Boesgaard, Vesterager, Pedersen, Christiansen, Scavenius; eSTREAM, RFC 4503): eight
// 32-bit state words and eight counters with a carry; key 16 bytes, an optional IV of 8 bytes. The
// byte order of the eSTREAM reference code (Crypto++): the key, the IV and the output as
// little-endian words (RFC 4503 prints its vectors with the bytes reversed).
//
//   g(u, v) = ((u + v)^2 ^ ((u + v)^2 >> 32)) mod 2^32
//   x0 = g0 + (g7 <<< 16) + (g6 <<< 16), x1 = g1 + (g0 <<< 8) + g7, ... (the even and odd patterns)
//   output: x0 ^ x5 >> 16 ^ x3 << 16, x2 ^ x7 >> 16 ^ x5 << 16, x4 ^ x1 >> 16 ^ x7 << 16, x6 ^ x3 >> 16 ^ x1 << 16

#include <bit>
#include <cstdint>
#include <span>
#include <stdexcept>

namespace dataforge {

namespace rabbit_detail {

struct state
{
    std::uint32_t x[8], c[8], carry;

    void next() noexcept
    {
        static constexpr std::uint32_t a[8] = { 0x4d34d34d, 0xd34d34d3, 0x34d34d34, 0x4d34d34d, 0xd34d34d3, 0x34d34d34, 0x4d34d34d, 0xd34d34d3 };
        for (int i = 0; i < 8; ++i) {
            const std::uint64_t t = std::uint64_t(c[i]) + a[i] + carry;
            c[i] = static_cast<std::uint32_t>(t);
            carry = static_cast<std::uint32_t>(t >> 32);
        }
        std::uint32_t g[8];
        for (int i = 0; i < 8; ++i) {
            const std::uint64_t u = std::uint32_t(x[i] + c[i]);
            const std::uint64_t z = u * u;
            g[i] = static_cast<std::uint32_t>(z ^ (z >> 32));
        }
        x[0] = g[0] + std::rotl(g[7], 16) + std::rotl(g[6], 16);
        x[1] = g[1] + std::rotl(g[0], 8) + g[7];
        x[2] = g[2] + std::rotl(g[1], 16) + std::rotl(g[0], 16);
        x[3] = g[3] + std::rotl(g[2], 8) + g[1];
        x[4] = g[4] + std::rotl(g[3], 16) + std::rotl(g[2], 16);
        x[5] = g[5] + std::rotl(g[4], 8) + g[3];
        x[6] = g[6] + std::rotl(g[5], 16) + std::rotl(g[4], 16);
        x[7] = g[7] + std::rotl(g[6], 8) + g[5];
    }
};

inline std::uint32_t load_le32(const unsigned char* p) noexcept
{
    return std::uint32_t(p[0]) | (std::uint32_t(p[1]) << 8) | (std::uint32_t(p[2]) << 16) | (std::uint32_t(p[3]) << 24);
}

}

class rabbit_keystream
{
public:
    static constexpr size_t block_size = 16;
    static constexpr const char* reuse_error =
        "rabbit: key or IV reuse, create a new quark with a fresh IV to encrypt another message";

    template <typename QrkT>
    void init(QrkT const& q)
    {
        using rabbit_detail::load_le32;
        if (q.key.size() != 16) throw std::invalid_argument("rabbit: wrong key size, 16 bytes expected");
        if (!q.iv.empty() && q.iv.size() != 8) throw std::invalid_argument("rabbit: wrong IV size, 8 bytes expected");
        std::uint32_t k[4];
        for (int i = 0; i < 4; ++i) k[i] = load_le32(q.key.data() + 4 * i);
        rabbit_detail::state& m = init_;
        for (int j = 0; j < 8; ++j) {
            if (j % 2 == 0) {
                m.x[j] = k[j / 2];
                m.c[j] = std::rotl(k[(j / 2 + 2) % 4], 16);
            } else {
                m.x[j] = (k[(j + 5) / 2 % 4] << 16) | (k[(j + 3) / 2 % 4] >> 16);
                m.c[j] = (k[j / 2] & 0xffff0000) | (k[(j / 2 + 1) % 4] & 0xffff);
            }
        }
        m.carry = 0;
        for (int i = 0; i < 4; ++i) m.next();
        for (int i = 0; i < 8; ++i) m.c[i] ^= m.x[(i + 4) % 8];
        if (!q.iv.empty()) {
            const std::uint32_t i0 = load_le32(q.iv.data()), i2 = load_le32(q.iv.data() + 4);
            const std::uint32_t t[4] = { i0, (i0 >> 16) | (i2 & 0xffff0000), i2, (i2 << 16) | (i0 & 0x0000ffff) };
            for (int i = 0; i < 8; ++i) m.c[i] ^= t[i % 4];
            for (int i = 0; i < 4; ++i) m.next();
        }
        s_ = m;
    }

    void reset() noexcept { s_ = init_; }

    const char* next_block(unsigned char* out) noexcept
    {
        s_.next();
        const std::uint32_t* x = s_.x;
        const std::uint32_t w[4] = {
            x[0] ^ (x[5] >> 16) ^ (x[3] << 16), x[2] ^ (x[7] >> 16) ^ (x[5] << 16),
            x[4] ^ (x[1] >> 16) ^ (x[7] << 16), x[6] ^ (x[3] >> 16) ^ (x[1] << 16)
        };
        for (int i = 0; i < 4; ++i) {
            for (int b = 0; b < 4; ++b) out[4 * i + b] = static_cast<unsigned char>(w[i] >> (8 * b));
        }
        return nullptr;
    }

private:
    rabbit_detail::state init_{}, s_{};
};

}
