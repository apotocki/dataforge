/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// SKIPJACK (NSA; "SKIPJACK and KEA Algorithm Specifications", 1998): 64-bit block, 80-bit key,
// 32 steps on four 16-bit words, 8 of rule A, 8 of rule B, 8 of A, 8 of B. The byte order of the
// specification: big-endian words w1..w4, key bytes cv0..cv9 in the given order (Crypto++ reverses
// the bytes of the key, the plaintext and the ciphertext).
//
//   G^k(g1 || g2): g3 = F(g2 ^ cv[4k]) ^ g1, g4 = F(g3 ^ cv[4k+1]) ^ g2,
//                  g5 = F(g4 ^ cv[4k+2]) ^ g3, g6 = F(g5 ^ cv[4k+3]) ^ g4 -> g5 || g6 (cv indices mod 10)
//   rule A: (w1, w2, w3, w4) <- (G(w1) ^ w4 ^ counter, G(w1), w2, w3)
//   rule B: (w1, w2, w3, w4) <- (w4, G(w1), w1 ^ w2 ^ counter, w3)

#include <bit>
#include <cstdint>
#include <span>
#include <stdexcept>

namespace dataforge {

namespace skipjack_detail {

inline constexpr unsigned char ftable[256] = {
    0xa3, 0xd7, 0x09, 0x83, 0xf8, 0x48, 0xf6, 0xf4, 0xb3, 0x21, 0x15, 0x78, 0x99, 0xb1, 0xaf, 0xf9,
    0xe7, 0x2d, 0x4d, 0x8a, 0xce, 0x4c, 0xca, 0x2e, 0x52, 0x95, 0xd9, 0x1e, 0x4e, 0x38, 0x44, 0x28,
    0x0a, 0xdf, 0x02, 0xa0, 0x17, 0xf1, 0x60, 0x68, 0x12, 0xb7, 0x7a, 0xc3, 0xe9, 0xfa, 0x3d, 0x53,
    0x96, 0x84, 0x6b, 0xba, 0xf2, 0x63, 0x9a, 0x19, 0x7c, 0xae, 0xe5, 0xf5, 0xf7, 0x16, 0x6a, 0xa2,
    0x39, 0xb6, 0x7b, 0x0f, 0xc1, 0x93, 0x81, 0x1b, 0xee, 0xb4, 0x1a, 0xea, 0xd0, 0x91, 0x2f, 0xb8,
    0x55, 0xb9, 0xda, 0x85, 0x3f, 0x41, 0xbf, 0xe0, 0x5a, 0x58, 0x80, 0x5f, 0x66, 0x0b, 0xd8, 0x90,
    0x35, 0xd5, 0xc0, 0xa7, 0x33, 0x06, 0x65, 0x69, 0x45, 0x00, 0x94, 0x56, 0x6d, 0x98, 0x9b, 0x76,
    0x97, 0xfc, 0xb2, 0xc2, 0xb0, 0xfe, 0xdb, 0x20, 0xe1, 0xeb, 0xd6, 0xe4, 0xdd, 0x47, 0x4a, 0x1d,
    0x42, 0xed, 0x9e, 0x6e, 0x49, 0x3c, 0xcd, 0x43, 0x27, 0xd2, 0x07, 0xd4, 0xde, 0xc7, 0x67, 0x18,
    0x89, 0xcb, 0x30, 0x1f, 0x8d, 0xc6, 0x8f, 0xaa, 0xc8, 0x74, 0xdc, 0xc9, 0x5d, 0x5c, 0x31, 0xa4,
    0x70, 0x88, 0x61, 0x2c, 0x9f, 0x0d, 0x2b, 0x87, 0x50, 0x82, 0x54, 0x64, 0x26, 0x7d, 0x03, 0x40,
    0x34, 0x4b, 0x1c, 0x73, 0xd1, 0xc4, 0xfd, 0x3b, 0xcc, 0xfb, 0x7f, 0xab, 0xe6, 0x3e, 0x5b, 0xa5,
    0xad, 0x04, 0x23, 0x9c, 0x14, 0x51, 0x22, 0xf0, 0x29, 0x79, 0x71, 0x7e, 0xff, 0x8c, 0x0e, 0xe2,
    0x0c, 0xef, 0xbc, 0x72, 0x75, 0x6f, 0x37, 0xa1, 0xec, 0xd3, 0x8e, 0x62, 0x8b, 0x86, 0x10, 0xe8,
    0x08, 0x77, 0x11, 0xbe, 0x92, 0x4f, 0x24, 0xc5, 0x32, 0x36, 0x9d, 0xcf, 0xf3, 0xa6, 0xbb, 0xac,
    0x5e, 0x6c, 0xa9, 0x13, 0x57, 0x25, 0xb5, 0xe3, 0xbd, 0xa8, 0x3a, 0x01, 0x05, 0x59, 0x2a, 0x46
};

}

template <typename DerivedT>
class skipjack_cipher
{
public:
    // the block as two big-endian 32-bit words: w1 || w2, w3 || w4
    inline static constexpr std::endian cipher_endianness() noexcept { return std::endian::big; };
    inline static constexpr size_t block_wsize() noexcept { return 2; } // in words
    inline static constexpr size_t word_size = 32; // in bits
    using word_type = uint_least32_t;

    template <typename QrkT>
    explicit skipjack_cipher(QrkT const&) {}

    void expand_key(std::span<const unsigned char> key)
    {
        if (key.size() != 10) throw std::invalid_argument("skipjack: wrong key size, 10 bytes expected");
        for (int i = 0; i < 10; ++i) cv_[i] = key[i];
    }

    void encrypt_block(const word_type* in, word_type* out) const noexcept
    {
        unsigned int w[4] = { (in[0] >> 16) & 0xffff, in[0] & 0xffff, (in[1] >> 16) & 0xffff, in[1] & 0xffff };
        for (unsigned int k = 0; k < 32; ++k) {
            const unsigned int counter = k + 1;
            const unsigned int g = gperm(w[0], k);
            if ((k / 8) % 2 == 0) { // rule A
                const unsigned int n1 = g ^ w[3] ^ counter;
                w[3] = w[2]; w[2] = w[1]; w[1] = g; w[0] = n1;
            } else { // rule B
                const unsigned int n3 = w[0] ^ w[1] ^ counter;
                w[1] = g; w[0] = w[3]; w[3] = w[2]; w[2] = n3;
            }
        }
        out[0] = (uint_least32_t(w[0]) << 16) | w[1];
        out[1] = (uint_least32_t(w[2]) << 16) | w[3];
    }

    void decrypt_block(const word_type* in, word_type* out) const noexcept
    {
        unsigned int w[4] = { (in[0] >> 16) & 0xffff, in[0] & 0xffff, (in[1] >> 16) & 0xffff, in[1] & 0xffff };
        for (unsigned int k = 32; k-- > 0;) {
            const unsigned int counter = k + 1;
            const unsigned int g = ginv(w[1], k); // the w1 before the step
            if ((k / 8) % 2 == 0) { // rule A
                const unsigned int o4 = w[0] ^ w[1] ^ counter;
                w[0] = g; w[1] = w[2]; w[2] = w[3]; w[3] = o4;
            } else { // rule B
                const unsigned int o2 = w[2] ^ g ^ counter;
                const unsigned int o4 = w[0];
                w[0] = g; w[2] = w[3]; w[1] = o2; w[3] = o4;
            }
        }
        out[0] = (uint_least32_t(w[0]) << 16) | w[1];
        out[1] = (uint_least32_t(w[2]) << 16) | w[3];
    }

    inline size_t calculate_size() const
    {
        return (sizeof(DerivedT) + sizeof(word_type) - 1) & ~(sizeof(word_type) - 1);
    }

private:
    unsigned int f(unsigned int x, unsigned int i) const noexcept
    {
        return skipjack_detail::ftable[(x ^ cv_[i % 10]) & 0xff];
    }

    unsigned int gperm(unsigned int w, unsigned int k) const noexcept
    {
        const unsigned int g1 = w >> 8, g2 = w & 0xff;
        const unsigned int g3 = f(g2, 4 * k) ^ g1;
        const unsigned int g4 = f(g3, 4 * k + 1) ^ g2;
        const unsigned int g5 = f(g4, 4 * k + 2) ^ g3;
        const unsigned int g6 = f(g5, 4 * k + 3) ^ g4;
        return (g5 << 8) | g6;
    }

    unsigned int ginv(unsigned int w, unsigned int k) const noexcept
    {
        const unsigned int g5 = w >> 8, g6 = w & 0xff;
        const unsigned int g4 = f(g5, 4 * k + 3) ^ g6;
        const unsigned int g3 = f(g4, 4 * k + 2) ^ g5;
        const unsigned int g2 = f(g3, 4 * k + 1) ^ g4;
        const unsigned int g1 = f(g2, 4 * k) ^ g3;
        return (g1 << 8) | g2;
    }

    unsigned char cv_[10];
};

struct skipjack_cipher_type_factory
{
    template <typename DerivedT>
    struct apply { using type = skipjack_cipher<DerivedT>; };
};

}
