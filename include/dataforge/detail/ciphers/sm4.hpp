/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// SM4, GB/T 32907-2016 (draft-ribose-cfrg-sm4): 128-bit block, 128-bit key, 32 rounds.
//
//   words are big-endian; X_0..X_3 = the block, K_0..K_3 = MK ^ FK
//   rk_i = K_{i+4} = K_i ^ T'(K_{i+1} ^ K_{i+2} ^ K_{i+3} ^ CK_i),  ck_{i,j} = (4i + j) * 7 mod 256
//   X_{i+4} = X_i ^ T(X_{i+1} ^ X_{i+2} ^ X_{i+3} ^ rk_i),        i = 0..31
//   output: X_35, X_34, X_33, X_32; decryption uses the round keys in the reverse order
//   T = L(tau), T' = L'(tau); tau: the S-box on every byte
//   L(B) = B ^ (B <<< 2) ^ (B <<< 10) ^ (B <<< 18) ^ (B <<< 24),  L'(B) = B ^ (B <<< 13) ^ (B <<< 23)

#include <bit>
#include <cstdint>
#include <span>
#include <stdexcept>

namespace dataforge {

namespace sm4_detail {

inline constexpr unsigned char sbox[256] = {
    0xd6, 0x90, 0xe9, 0xfe, 0xcc, 0xe1, 0x3d, 0xb7, 0x16, 0xb6, 0x14, 0xc2, 0x28, 0xfb, 0x2c, 0x05,
    0x2b, 0x67, 0x9a, 0x76, 0x2a, 0xbe, 0x04, 0xc3, 0xaa, 0x44, 0x13, 0x26, 0x49, 0x86, 0x06, 0x99,
    0x9c, 0x42, 0x50, 0xf4, 0x91, 0xef, 0x98, 0x7a, 0x33, 0x54, 0x0b, 0x43, 0xed, 0xcf, 0xac, 0x62,
    0xe4, 0xb3, 0x1c, 0xa9, 0xc9, 0x08, 0xe8, 0x95, 0x80, 0xdf, 0x94, 0xfa, 0x75, 0x8f, 0x3f, 0xa6,
    0x47, 0x07, 0xa7, 0xfc, 0xf3, 0x73, 0x17, 0xba, 0x83, 0x59, 0x3c, 0x19, 0xe6, 0x85, 0x4f, 0xa8,
    0x68, 0x6b, 0x81, 0xb2, 0x71, 0x64, 0xda, 0x8b, 0xf8, 0xeb, 0x0f, 0x4b, 0x70, 0x56, 0x9d, 0x35,
    0x1e, 0x24, 0x0e, 0x5e, 0x63, 0x58, 0xd1, 0xa2, 0x25, 0x22, 0x7c, 0x3b, 0x01, 0x21, 0x78, 0x87,
    0xd4, 0x00, 0x46, 0x57, 0x9f, 0xd3, 0x27, 0x52, 0x4c, 0x36, 0x02, 0xe7, 0xa0, 0xc4, 0xc8, 0x9e,
    0xea, 0xbf, 0x8a, 0xd2, 0x40, 0xc7, 0x38, 0xb5, 0xa3, 0xf7, 0xf2, 0xce, 0xf9, 0x61, 0x15, 0xa1,
    0xe0, 0xae, 0x5d, 0xa4, 0x9b, 0x34, 0x1a, 0x55, 0xad, 0x93, 0x32, 0x30, 0xf5, 0x8c, 0xb1, 0xe3,
    0x1d, 0xf6, 0xe2, 0x2e, 0x82, 0x66, 0xca, 0x60, 0xc0, 0x29, 0x23, 0xab, 0x0d, 0x53, 0x4e, 0x6f,
    0xd5, 0xdb, 0x37, 0x45, 0xde, 0xfd, 0x8e, 0x2f, 0x03, 0xff, 0x6a, 0x72, 0x6d, 0x6c, 0x5b, 0x51,
    0x8d, 0x1b, 0xaf, 0x92, 0xbb, 0xdd, 0xbc, 0x7f, 0x11, 0xd9, 0x5c, 0x41, 0x1f, 0x10, 0x5a, 0xd8,
    0x0a, 0xc1, 0x31, 0x88, 0xa5, 0xcd, 0x7b, 0xbd, 0x2d, 0x74, 0xd0, 0x12, 0xb8, 0xe5, 0xb4, 0xb0,
    0x89, 0x69, 0x97, 0x4a, 0x0c, 0x96, 0x77, 0x7e, 0x65, 0xb9, 0xf1, 0x09, 0xc5, 0x6e, 0xc6, 0x84,
    0x18, 0xf0, 0x7d, 0xec, 0x3a, 0xdc, 0x4d, 0x20, 0x79, 0xee, 0x5f, 0x3e, 0xd7, 0xcb, 0x39, 0x48,
};

inline constexpr uint_least32_t fk[4] = { 0xa3b1bac6, 0x56aa3350, 0x677d9197, 0xb27022dc };

inline uint_least32_t rotl(uint_least32_t v, int n) noexcept
{
    return ((v << n) | (v >> (32 - n))) & 0xffffffff;
}

inline uint_least32_t tau(uint_least32_t a) noexcept
{
    return (uint_least32_t(sbox[(a >> 24) & 0xff]) << 24) | (uint_least32_t(sbox[(a >> 16) & 0xff]) << 16)
        | (uint_least32_t(sbox[(a >> 8) & 0xff]) << 8) | uint_least32_t(sbox[a & 0xff]);
}

inline uint_least32_t t(uint_least32_t a) noexcept
{
    uint_least32_t b = tau(a);
    return b ^ rotl(b, 2) ^ rotl(b, 10) ^ rotl(b, 18) ^ rotl(b, 24);
}

inline uint_least32_t t_key(uint_least32_t a) noexcept
{
    uint_least32_t b = tau(a);
    return b ^ rotl(b, 13) ^ rotl(b, 23);
}

inline uint_least32_t ck(int i) noexcept
{
    uint_least32_t r = 0;
    for (int j = 0; j < 4; ++j) r = (r << 8) | static_cast<uint_least32_t>(((4 * i + j) * 7) & 0xff);
    return r;
}

inline void crypt(const uint_least32_t* rk, bool decrypt, const uint_least32_t* in, uint_least32_t* out) noexcept
{
    uint_least32_t x0 = in[0], x1 = in[1], x2 = in[2], x3 = in[3];
    for (int i = 0; i < 32; ++i) {
        uint_least32_t k = rk[decrypt ? 31 - i : i];
        uint_least32_t x4 = x0 ^ t(x1 ^ x2 ^ x3 ^ k);
        x0 = x1; x1 = x2; x2 = x3; x3 = x4;
    }
    out[0] = x3; out[1] = x2; out[2] = x1; out[3] = x0;
}

// the 32 round keys of a 16-byte key
inline void expand_key(const unsigned char* key, uint_least32_t* rk) noexcept
{
    uint_least32_t k[4];
    for (int i = 0; i < 4; ++i) {
        k[i] = ((uint_least32_t(key[4 * i]) << 24) | (uint_least32_t(key[4 * i + 1]) << 16)
            | (uint_least32_t(key[4 * i + 2]) << 8) | uint_least32_t(key[4 * i + 3])) ^ fk[i];
    }
    for (int i = 0; i < 32; ++i) {
        uint_least32_t next = k[0] ^ t_key(k[1] ^ k[2] ^ k[3] ^ ck(i));
        rk[i] = next;
        k[0] = k[1]; k[1] = k[2]; k[2] = k[3]; k[3] = next;
    }
}

}

template <typename DerivedT>
class sm4_cipher
{
public:
    inline static constexpr std::endian cipher_endianness() noexcept { return std::endian::big; };
    inline static constexpr size_t block_wsize() noexcept { return 4; } // in words
    inline static constexpr size_t word_size = 32; // in bits
    using word_type = uint_least32_t;

    template <typename QrkT>
    explicit sm4_cipher(QrkT const&) {}

    void expand_key(std::span<const unsigned char> key)
    {
        if (key.size() != 16) {
            throw std::invalid_argument("sm4: wrong key size, 16 bytes expected");
        }
        sm4_detail::expand_key(key.data(), rk_);
    }

    void encrypt_block(const word_type* in, word_type* out) noexcept { sm4_detail::crypt(rk_, false, in, out); }
    void decrypt_block(const word_type* in, word_type* out) noexcept { sm4_detail::crypt(rk_, true, in, out); }

    inline size_t calculate_size() const
    {
        return (sizeof(DerivedT) + sizeof(word_type) - 1) & ~(sizeof(word_type) - 1);
    }

private:
    word_type rk_[32];
};

struct sm4_cipher_type_factory
{
    template <typename DerivedT>
    struct apply { using type = sm4_cipher<DerivedT>; };
};

}
