/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

#include <new>
#include <bit>
#include <cstdint>
#include <span>

namespace dataforge {

// Kuznyechik, GOST R 34.12-2015 (RFC 7801): 128-bit block, 256-bit key.
// The block is handled as two 64-bit big-endian words: the first byte of the block is
// a_15, the most significant byte of the standard's notation (the byte order of the
// standard's hex examples).
template <typename DerivedT>
class kuznyechik_cipher
{
public:
    inline static constexpr std::endian cipher_endianness() noexcept { return std::endian::big; };
    inline static constexpr size_t block_wsize() noexcept { return 2; } // in words
    inline static constexpr size_t word_size = 64; // in bits
    using word_type = uint_least64_t;

    template <typename QrkT>
    explicit kuznyechik_cipher(QrkT const& q);

    void expand_key(std::span<const unsigned char> key);
    void encrypt_block(const word_type* in, word_type* out) noexcept;
    void decrypt_block(const word_type* in, word_type* out) noexcept;

    inline size_t calculate_size() const
    {
        return (sizeof(DerivedT) + sizeof(word_type) - 1) & ~(sizeof(word_type) - 1);
    }

private:
    word_type ek_[10][2]; // K_1..K_10
    word_type dk_[10][2]; // K_1, L^-1(K_2)..L^-1(K_9), K_10
};

struct kuznyechik_cipher_type_factory
{
    template <typename DerivedT>
    struct apply { using type = kuznyechik_cipher<DerivedT>; };
};

}

#include "kuznyechik.ipp"
