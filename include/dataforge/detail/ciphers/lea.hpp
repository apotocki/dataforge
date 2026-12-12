/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// LEA (KS X 3246, ISO/IEC 29192-2): 128-bit block, 128, 192 or 256-bit key, 24, 28 or 32 rounds.
// An ARX design on 32-bit little-endian words.
//
//   round i: X0' = ROL9((X0 ^ RK0) + (X1 ^ RK1)), X1' = ROR5((X1 ^ RK2) + (X2 ^ RK3)),
//            X2' = ROR3((X2 ^ RK4) + (X3 ^ RK5)), X3' = X0
//   the key schedule adds rotations of the constants delta to the key words T and rotates them;
//   LEA-128 uses RK = (T0, T1, T2, T1, T3, T1), LEA-192 and LEA-256 six different words.

#include <bit>
#include <cstdint>
#include <span>
#include <stdexcept>

namespace dataforge {

namespace lea_detail {

inline constexpr uint_least32_t delta[8] = {
    0xc3efe9db, 0x44626b02, 0x79e27c8a, 0x78df30ec, 0x715ea49e, 0xc785da0a, 0xe04ef22a, 0xe5c40957
};

inline uint_least32_t rol(uint_least32_t v, unsigned int n) noexcept
{
    n &= 31;
    return n ? ((v << n) | (v >> (32 - n))) & 0xffffffff : v;
}

inline uint_least32_t ror(uint_least32_t v, unsigned int n) noexcept { return rol(v, 32 - (n & 31)); }

}

template <typename DerivedT>
class lea_cipher
{
public:
    inline static constexpr std::endian cipher_endianness() noexcept { return std::endian::little; };
    inline static constexpr size_t block_wsize() noexcept { return 4; } // in words
    inline static constexpr size_t word_size = 32; // in bits
    using word_type = uint_least32_t;

    template <typename QrkT>
    explicit lea_cipher(QrkT const&) {}

    void expand_key(std::span<const unsigned char> key)
    {
        using namespace lea_detail;
        const size_t nk = key.size() / 4;
        if (key.size() != 16 && key.size() != 24 && key.size() != 32) {
            throw std::invalid_argument("lea: wrong key size, 16, 24 or 32 bytes expected");
        }
        uint_least32_t t[8];
        for (size_t i = 0; i < nk; ++i) {
            t[i] = uint_least32_t(key[4 * i]) | (uint_least32_t(key[4 * i + 1]) << 8)
                | (uint_least32_t(key[4 * i + 2]) << 16) | (uint_least32_t(key[4 * i + 3]) << 24);
        }
        static constexpr unsigned int rot[6] = { 1, 3, 6, 11, 13, 17 };
        rounds_ = nk == 4 ? 24 : nk == 6 ? 28 : 32;
        for (unsigned int i = 0; i < rounds_; ++i) {
            uint_least32_t* rk = rk_ + 6 * i;
            if (nk == 4) {
                const uint_least32_t d = delta[i % 4];
                for (unsigned int j = 0; j < 4; ++j) t[j] = rol((t[j] + rol(d, i + j)) & 0xffffffff, rot[j]);
                rk[0] = t[0]; rk[1] = t[1]; rk[2] = t[2]; rk[3] = t[1]; rk[4] = t[3]; rk[5] = t[1];
            } else if (nk == 6) {
                const uint_least32_t d = delta[i % 6];
                for (unsigned int j = 0; j < 6; ++j) {
                    t[j] = rol((t[j] + rol(d, i + j)) & 0xffffffff, rot[j]);
                    rk[j] = t[j];
                }
            } else {
                const uint_least32_t d = delta[i % 8];
                for (unsigned int j = 0; j < 6; ++j) {
                    uint_least32_t& w = t[(6 * i + j) % 8];
                    w = rol((w + rol(d, i + j)) & 0xffffffff, rot[j]);
                    rk[j] = w;
                }
            }
        }
    }

    void encrypt_block(const word_type* in, word_type* out) const noexcept
    {
        using namespace lea_detail;
        uint_least32_t x0 = in[0], x1 = in[1], x2 = in[2], x3 = in[3];
        for (unsigned int i = 0; i < rounds_; ++i) {
            const uint_least32_t* rk = rk_ + 6 * i;
            const uint_least32_t n0 = rol(((x0 ^ rk[0]) + (x1 ^ rk[1])) & 0xffffffff, 9);
            const uint_least32_t n1 = ror(((x1 ^ rk[2]) + (x2 ^ rk[3])) & 0xffffffff, 5);
            const uint_least32_t n2 = ror(((x2 ^ rk[4]) + (x3 ^ rk[5])) & 0xffffffff, 3);
            x3 = x0; x0 = n0; x1 = n1; x2 = n2;
        }
        out[0] = x0; out[1] = x1; out[2] = x2; out[3] = x3;
    }

    void decrypt_block(const word_type* in, word_type* out) const noexcept
    {
        using namespace lea_detail;
        uint_least32_t x0 = in[0], x1 = in[1], x2 = in[2], x3 = in[3];
        for (unsigned int i = rounds_; i-- > 0;) {
            const uint_least32_t* rk = rk_ + 6 * i;
            const uint_least32_t p0 = x3;
            const uint_least32_t p1 = ((ror(x0, 9) - (p0 ^ rk[0])) & 0xffffffff) ^ rk[1];
            const uint_least32_t p2 = ((rol(x1, 5) - (p1 ^ rk[2])) & 0xffffffff) ^ rk[3];
            const uint_least32_t p3 = ((rol(x2, 3) - (p2 ^ rk[4])) & 0xffffffff) ^ rk[5];
            x0 = p0; x1 = p1; x2 = p2; x3 = p3;
        }
        out[0] = x0; out[1] = x1; out[2] = x2; out[3] = x3;
    }

    inline size_t calculate_size() const
    {
        return (sizeof(DerivedT) + sizeof(word_type) - 1) & ~(sizeof(word_type) - 1);
    }

private:
    word_type rk_[6 * 32];
    unsigned int rounds_ = 24;
};

struct lea_cipher_type_factory
{
    template <typename DerivedT>
    struct apply { using type = lea_cipher<DerivedT>; };
};

}
