/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// IDEA (Lai, Massey, 1991; ISO/IEC 18033-3): 64-bit block, 128-bit key, 8 rounds and an output
// transformation. Three group operations on 16-bit words: XOR, addition modulo 2^16 and
// multiplication modulo 2^16 + 1 (the word 0 stands for 2^16).
//
//   words are big-endian; round r with the subkeys Z_{6r}..Z_{6r+5}:
//     X1 = X1 * Z0, X2 += Z1, X3 += Z2, X4 = X4 * Z3
//     t0 = (X1 ^ X3) * Z4, t1 = (t0 + (X2 ^ X4)) * Z5, t0 += t1
//     X1 ^= t1, X4 ^= t0, (X2, X3) = (X3 ^ t1, X2 ^ t0)
//   output: X1 * Z48, X3 + Z49, X2 + Z50, X4 * Z51 (the last swap undone)
//   subkeys: the key as 8 words, then the 128-bit key rotated left by 25 bits, 8 words a time
//   decryption: the same function with the inverted subkeys (multiplicative and additive inverses,
//   the two additive keys of the inner rounds swapped)

#include <bit>
#include <cstdint>
#include <span>
#include <stdexcept>

namespace dataforge {

namespace idea_detail {

// multiplication modulo 2^16 + 1, 0 is 2^16
inline uint_least16_t mul(uint_least32_t a, uint_least32_t b) noexcept
{
    if (a == 0) return static_cast<uint_least16_t>((0x10001 - b) & 0xffff);
    if (b == 0) return static_cast<uint_least16_t>((0x10001 - a) & 0xffff);
    const uint_least32_t p = a * b;
    const uint_least32_t lo = p & 0xffff, hi = p >> 16;
    return static_cast<uint_least16_t>((lo - hi + (lo < hi ? 1 : 0)) & 0xffff);
}

// the multiplicative inverse modulo 2^16 + 1 (a prime): x^(2^16 - 1); 0 (2^16 = -1) is its own inverse
inline uint_least16_t mul_inverse(uint_least16_t x) noexcept
{
    uint_least16_t r = 1, b = x;
    for (uint_least32_t e = 0xffff; e; e >>= 1) {
        if (e & 1) r = mul(r, b);
        b = mul(b, b);
    }
    return r;
}

inline uint_least16_t neg(uint_least16_t x) noexcept { return static_cast<uint_least16_t>((0x10000 - x) & 0xffff); }

inline void crypt(const uint_least16_t* z, const uint_least16_t* in, uint_least16_t* out) noexcept
{
    uint_least32_t x1 = in[0], x2 = in[1], x3 = in[2], x4 = in[3];
    for (unsigned int r = 0; r < 8; ++r, z += 6) {
        x1 = mul(x1, z[0]);
        x2 = (x2 + z[1]) & 0xffff;
        x3 = (x3 + z[2]) & 0xffff;
        x4 = mul(x4, z[3]);
        uint_least32_t t0 = mul(x1 ^ x3, z[4]);
        const uint_least32_t t1 = mul((t0 + (x2 ^ x4)) & 0xffff, z[5]);
        t0 = (t0 + t1) & 0xffff;
        x1 ^= t1;
        x4 ^= t0;
        const uint_least32_t t = x2 ^ t0;
        x2 = x3 ^ t1;
        x3 = t;
    }
    out[0] = mul(x1, z[0]);
    out[1] = static_cast<uint_least16_t>((x3 + z[1]) & 0xffff);
    out[2] = static_cast<uint_least16_t>((x2 + z[2]) & 0xffff);
    out[3] = mul(x4, z[3]);
}

}

template <typename DerivedT>
class idea_cipher
{
public:
    inline static constexpr std::endian cipher_endianness() noexcept { return std::endian::big; };
    inline static constexpr size_t block_wsize() noexcept { return 4; } // in words
    inline static constexpr size_t word_size = 16; // in bits
    using word_type = uint_least16_t;

    template <typename QrkT>
    explicit idea_cipher(QrkT const&) {}

    void expand_key(std::span<const unsigned char> key)
    {
        using namespace idea_detail;
        if (key.size() != 16) {
            throw std::invalid_argument("idea: wrong key size, 16 bytes expected");
        }
        uint_least64_t hi = 0, lo = 0;
        for (size_t i = 0; i < 8; ++i) {
            hi = (hi << 8) | key[i];
            lo = (lo << 8) | key[8 + i];
        }
        for (unsigned int i = 0; i < 52; i += 8) {
            for (unsigned int j = 0; j < 8 && i + j < 52; ++j) {
                const uint_least64_t w = j < 4 ? hi >> (48 - 16 * j) : lo >> (48 - 16 * (j - 4));
                enc_[i + j] = static_cast<word_type>(w & 0xffff);
            }
            // the 128-bit key <<< 25
            const uint_least64_t nhi = (hi << 25) | (lo >> 39), nlo = (lo << 25) | (hi >> 39);
            hi = nhi & 0xffffffffffffffff;
            lo = nlo & 0xffffffffffffffff;
        }

        const word_type* z = enc_;
        word_type* d = dec_;
        d[0] = mul_inverse(z[48]); d[1] = neg(z[49]); d[2] = neg(z[50]); d[3] = mul_inverse(z[51]);
        for (unsigned int r = 1; r < 8; ++r) {
            const unsigned int e = 48 - 6 * r; // the decryption round r undoes the encryption round 8 - r
            d[6 * r - 2] = z[e + 4]; d[6 * r - 1] = z[e + 5];
            d[6 * r] = mul_inverse(z[e]); d[6 * r + 1] = neg(z[e + 2]); d[6 * r + 2] = neg(z[e + 1]); d[6 * r + 3] = mul_inverse(z[e + 3]);
        }
        d[46] = z[4]; d[47] = z[5];
        d[48] = mul_inverse(z[0]); d[49] = neg(z[1]); d[50] = neg(z[2]); d[51] = mul_inverse(z[3]);
    }

    void encrypt_block(const word_type* in, word_type* out) const noexcept { idea_detail::crypt(enc_, in, out); }
    void decrypt_block(const word_type* in, word_type* out) const noexcept { idea_detail::crypt(dec_, in, out); }

    inline size_t calculate_size() const
    {
        return (sizeof(DerivedT) + sizeof(word_type) - 1) & ~(sizeof(word_type) - 1);
    }

private:
    word_type enc_[52], dec_[52];
};

struct idea_cipher_type_factory
{
    template <typename DerivedT>
    struct apply { using type = idea_cipher<DerivedT>; };
};

}
