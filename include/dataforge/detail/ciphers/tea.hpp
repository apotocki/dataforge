/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// TEA (Wheeler, Needham, 1994) and XTEA (1997): 64-bit block, 128-bit key, big-endian 32-bit
// words (the byte order of Crypto++ and Botan); a cycle is two Feistel rounds, 32 cycles by default.
//
//   TEA cycle:  sum += delta; y += ((z << 4) + k0) ^ (z + sum) ^ ((z >> 5) + k1);
//                             z += ((y << 4) + k2) ^ (y + sum) ^ ((y >> 5) + k3)
//   XTEA cycle: y += ((z << 4 ^ z >> 5) + z) ^ (sum + k[sum & 3]); sum += delta;
//               z += ((y << 4 ^ y >> 5) + y) ^ (sum + k[sum >> 11 & 3])

#include <bit>
#include <cstdint>
#include <span>
#include <stdexcept>

namespace dataforge {

template <bool XteaV, typename DerivedT>
class tea_cipher
{
public:
    inline static constexpr std::endian cipher_endianness() noexcept { return std::endian::big; };
    inline static constexpr size_t block_wsize() noexcept { return 2; } // in words
    inline static constexpr size_t word_size = 32; // in bits
    using word_type = uint_least32_t;

    static constexpr uint_least32_t delta = 0x9e3779b9;

    template <typename QrkT>
    explicit tea_cipher(QrkT const& q)
        : rounds_{ q.rounds }
    {
        if (rounds_ == 0) throw std::invalid_argument(XteaV ? "xtea: the number of cycles must be positive" : "tea: the number of cycles must be positive");
    }

    void expand_key(std::span<const unsigned char> key)
    {
        if (key.size() != 16) throw std::invalid_argument(XteaV ? "xtea: wrong key size, 16 bytes expected" : "tea: wrong key size, 16 bytes expected");
        for (int i = 0; i < 4; ++i) {
            k_[i] = (uint_least32_t(key[4 * i]) << 24) | (uint_least32_t(key[4 * i + 1]) << 16) | (uint_least32_t(key[4 * i + 2]) << 8) | key[4 * i + 3];
        }
    }

    void encrypt_block(const word_type* in, word_type* out) const noexcept
    {
        uint_least32_t y = in[0] & 0xffffffff, z = in[1] & 0xffffffff, sum = 0;
        for (unsigned int i = 0; i < rounds_; ++i) {
            if constexpr (XteaV) {
                y += (((z << 4) ^ (z >> 5)) + z) ^ (sum + k_[sum & 3]);
                sum += delta;
                z += (((y << 4) ^ (y >> 5)) + y) ^ (sum + k_[(sum >> 11) & 3]);
            } else {
                sum += delta;
                y += ((z << 4) + k_[0]) ^ (z + sum) ^ ((z >> 5) + k_[1]);
                z += ((y << 4) + k_[2]) ^ (y + sum) ^ ((y >> 5) + k_[3]);
            }
            y &= 0xffffffff; z &= 0xffffffff; sum &= 0xffffffff;
        }
        out[0] = y;
        out[1] = z;
    }

    void decrypt_block(const word_type* in, word_type* out) const noexcept
    {
        uint_least32_t y = in[0] & 0xffffffff, z = in[1] & 0xffffffff;
        uint_least32_t sum = static_cast<uint_least32_t>((uint_least64_t(delta) * rounds_) & 0xffffffff);
        for (unsigned int i = 0; i < rounds_; ++i) {
            if constexpr (XteaV) {
                z -= (((y << 4) ^ (y >> 5)) + y) ^ (sum + k_[(sum >> 11) & 3]);
                sum -= delta;
                y -= (((z << 4) ^ (z >> 5)) + z) ^ (sum + k_[sum & 3]);
            } else {
                z -= ((y << 4) + k_[2]) ^ (y + sum) ^ ((y >> 5) + k_[3]);
                y -= ((z << 4) + k_[0]) ^ (z + sum) ^ ((z >> 5) + k_[1]);
                sum -= delta;
            }
            y &= 0xffffffff; z &= 0xffffffff; sum &= 0xffffffff;
        }
        out[0] = y;
        out[1] = z;
    }

    inline size_t calculate_size() const
    {
        return (sizeof(DerivedT) + sizeof(word_type) - 1) & ~(sizeof(word_type) - 1);
    }

private:
    unsigned int rounds_;
    uint_least32_t k_[4];
};

template <bool XteaV>
struct tea_cipher_type_factory
{
    template <typename DerivedT>
    struct apply { using type = tea_cipher<XteaV, DerivedT>; };
};

}
