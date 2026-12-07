/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// Twofish (Schneier, Kelsey, Whiting, Wagner, Hall, Ferguson, 1998): 128-bit block, keys up to
// 256 bits (padded with zeros to 128, 192 or 256 bits), 16 rounds.
//
//   words are little-endian; R_i = P_i ^ K_i (input whitening)
//   round r: T0 = g(R0), T1 = g(R1 <<< 8), R2 = (R2 ^ (T0 + T1 + K_{2r+8})) >>> 1,
//            R3 = (R3 <<< 1) ^ (T0 + 2 T1 + K_{2r+9}), then (R0, R1, R2, R3) = (R2, R3, R0, R1)
//   output: C_i = R_{(i+2) mod 4} ^ K_{i+4} (the last swap undone)
//   g(X) = h(X, S); h: the q0/q1 chain keyed by the words of L, then the MDS matrix over
//   GF(2^8)/x^8+x^6+x^5+x^3+1; S_i = RS * (key bytes 8i..8i+7) over GF(2^8)/x^8+x^6+x^3+x^2+1, S reversed
//   subkeys: A = h(2i rho, Me), B = h((2i+1) rho, Mo) <<< 8, K_{2i} = A + B, K_{2i+1} = (A + 2B) <<< 9,
//   rho = 0x01010101, Me/Mo: the even/odd key words
//   g is precomputed for the key: four 256-entry tables (the q chain with S and an MDS column)

#include <bit>
#include <cstdint>
#include <span>
#include <stdexcept>

namespace dataforge {

namespace twofish_detail {

inline constexpr unsigned char q0[256] = {
    0xa9, 0x67, 0xb3, 0xe8, 0x04, 0xfd, 0xa3, 0x76, 0x9a, 0x92, 0x80, 0x78, 0xe4, 0xdd, 0xd1, 0x38,
    0x0d, 0xc6, 0x35, 0x98, 0x18, 0xf7, 0xec, 0x6c, 0x43, 0x75, 0x37, 0x26, 0xfa, 0x13, 0x94, 0x48,
    0xf2, 0xd0, 0x8b, 0x30, 0x84, 0x54, 0xdf, 0x23, 0x19, 0x5b, 0x3d, 0x59, 0xf3, 0xae, 0xa2, 0x82,
    0x63, 0x01, 0x83, 0x2e, 0xd9, 0x51, 0x9b, 0x7c, 0xa6, 0xeb, 0xa5, 0xbe, 0x16, 0x0c, 0xe3, 0x61,
    0xc0, 0x8c, 0x3a, 0xf5, 0x73, 0x2c, 0x25, 0x0b, 0xbb, 0x4e, 0x89, 0x6b, 0x53, 0x6a, 0xb4, 0xf1,
    0xe1, 0xe6, 0xbd, 0x45, 0xe2, 0xf4, 0xb6, 0x66, 0xcc, 0x95, 0x03, 0x56, 0xd4, 0x1c, 0x1e, 0xd7,
    0xfb, 0xc3, 0x8e, 0xb5, 0xe9, 0xcf, 0xbf, 0xba, 0xea, 0x77, 0x39, 0xaf, 0x33, 0xc9, 0x62, 0x71,
    0x81, 0x79, 0x09, 0xad, 0x24, 0xcd, 0xf9, 0xd8, 0xe5, 0xc5, 0xb9, 0x4d, 0x44, 0x08, 0x86, 0xe7,
    0xa1, 0x1d, 0xaa, 0xed, 0x06, 0x70, 0xb2, 0xd2, 0x41, 0x7b, 0xa0, 0x11, 0x31, 0xc2, 0x27, 0x90,
    0x20, 0xf6, 0x60, 0xff, 0x96, 0x5c, 0xb1, 0xab, 0x9e, 0x9c, 0x52, 0x1b, 0x5f, 0x93, 0x0a, 0xef,
    0x91, 0x85, 0x49, 0xee, 0x2d, 0x4f, 0x8f, 0x3b, 0x47, 0x87, 0x6d, 0x46, 0xd6, 0x3e, 0x69, 0x64,
    0x2a, 0xce, 0xcb, 0x2f, 0xfc, 0x97, 0x05, 0x7a, 0xac, 0x7f, 0xd5, 0x1a, 0x4b, 0x0e, 0xa7, 0x5a,
    0x28, 0x14, 0x3f, 0x29, 0x88, 0x3c, 0x4c, 0x02, 0xb8, 0xda, 0xb0, 0x17, 0x55, 0x1f, 0x8a, 0x7d,
    0x57, 0xc7, 0x8d, 0x74, 0xb7, 0xc4, 0x9f, 0x72, 0x7e, 0x15, 0x22, 0x12, 0x58, 0x07, 0x99, 0x34,
    0x6e, 0x50, 0xde, 0x68, 0x65, 0xbc, 0xdb, 0xf8, 0xc8, 0xa8, 0x2b, 0x40, 0xdc, 0xfe, 0x32, 0xa4,
    0xca, 0x10, 0x21, 0xf0, 0xd3, 0x5d, 0x0f, 0x00, 0x6f, 0x9d, 0x36, 0x42, 0x4a, 0x5e, 0xc1, 0xe0,
};
inline constexpr unsigned char q1[256] = {
    0x75, 0xf3, 0xc6, 0xf4, 0xdb, 0x7b, 0xfb, 0xc8, 0x4a, 0xd3, 0xe6, 0x6b, 0x45, 0x7d, 0xe8, 0x4b,
    0xd6, 0x32, 0xd8, 0xfd, 0x37, 0x71, 0xf1, 0xe1, 0x30, 0x0f, 0xf8, 0x1b, 0x87, 0xfa, 0x06, 0x3f,
    0x5e, 0xba, 0xae, 0x5b, 0x8a, 0x00, 0xbc, 0x9d, 0x6d, 0xc1, 0xb1, 0x0e, 0x80, 0x5d, 0xd2, 0xd5,
    0xa0, 0x84, 0x07, 0x14, 0xb5, 0x90, 0x2c, 0xa3, 0xb2, 0x73, 0x4c, 0x54, 0x92, 0x74, 0x36, 0x51,
    0x38, 0xb0, 0xbd, 0x5a, 0xfc, 0x60, 0x62, 0x96, 0x6c, 0x42, 0xf7, 0x10, 0x7c, 0x28, 0x27, 0x8c,
    0x13, 0x95, 0x9c, 0xc7, 0x24, 0x46, 0x3b, 0x70, 0xca, 0xe3, 0x85, 0xcb, 0x11, 0xd0, 0x93, 0xb8,
    0xa6, 0x83, 0x20, 0xff, 0x9f, 0x77, 0xc3, 0xcc, 0x03, 0x6f, 0x08, 0xbf, 0x40, 0xe7, 0x2b, 0xe2,
    0x79, 0x0c, 0xaa, 0x82, 0x41, 0x3a, 0xea, 0xb9, 0xe4, 0x9a, 0xa4, 0x97, 0x7e, 0xda, 0x7a, 0x17,
    0x66, 0x94, 0xa1, 0x1d, 0x3d, 0xf0, 0xde, 0xb3, 0x0b, 0x72, 0xa7, 0x1c, 0xef, 0xd1, 0x53, 0x3e,
    0x8f, 0x33, 0x26, 0x5f, 0xec, 0x76, 0x2a, 0x49, 0x81, 0x88, 0xee, 0x21, 0xc4, 0x1a, 0xeb, 0xd9,
    0xc5, 0x39, 0x99, 0xcd, 0xad, 0x31, 0x8b, 0x01, 0x18, 0x23, 0xdd, 0x1f, 0x4e, 0x2d, 0xf9, 0x48,
    0x4f, 0xf2, 0x65, 0x8e, 0x78, 0x5c, 0x58, 0x19, 0x8d, 0xe5, 0x98, 0x57, 0x67, 0x7f, 0x05, 0x64,
    0xaf, 0x63, 0xb6, 0xfe, 0xf5, 0xb7, 0x3c, 0xa5, 0xce, 0xe9, 0x68, 0x44, 0xe0, 0x4d, 0x43, 0x69,
    0x29, 0x2e, 0xac, 0x15, 0x59, 0xa8, 0x0a, 0x9e, 0x6e, 0x47, 0xdf, 0x34, 0x35, 0x6a, 0xcf, 0xdc,
    0x22, 0xc9, 0xc0, 0x9b, 0x89, 0xd4, 0xed, 0xab, 0x12, 0xa2, 0x0d, 0x52, 0xbb, 0x02, 0x2f, 0xa9,
    0xd7, 0x61, 0x1e, 0xb4, 0x50, 0x04, 0xf6, 0xc2, 0x16, 0x25, 0x86, 0x56, 0x55, 0x09, 0xbe, 0x91,
};

constexpr unsigned int gf_mul(unsigned int a, unsigned int b, unsigned int poly) noexcept
{
    unsigned int r = 0;
    while (b) {
        if (b & 1) r ^= a;
        a <<= 1;
        if (a & 0x100) a ^= poly;
        b >>= 1;
    }
    return r;
}

inline constexpr unsigned char mds_matrix[4][4] = {
    { 0x01, 0xef, 0x5b, 0x5b },
    { 0x5b, 0xef, 0xef, 0x01 },
    { 0xef, 0x5b, 0x01, 0xef },
    { 0xef, 0x01, 0xef, 0x5b },
};

inline constexpr unsigned char rs_matrix[4][8] = {
    { 0x01, 0xa4, 0x55, 0x87, 0x5a, 0x58, 0xdb, 0x9e },
    { 0xa4, 0x56, 0x82, 0xf3, 0x1e, 0xc6, 0x68, 0xe5 },
    { 0x02, 0xa1, 0xfc, 0xc1, 0x47, 0xae, 0x3d, 0x19 },
    { 0xa4, 0x55, 0x87, 0x5a, 0x58, 0xdb, 0x9e, 0x03 },
};

// mds[j][x]: the MDS matrix times the vector with x in the position j, as a little-endian word
struct mds_tables { uint_least32_t t[4][256]; };

constexpr mds_tables make_mds_tables() noexcept
{
    mds_tables r{};
    for (unsigned int j = 0; j < 4; ++j) {
        for (unsigned int x = 0; x < 256; ++x) {
            uint_least32_t w = 0;
            for (unsigned int i = 0; i < 4; ++i) w |= uint_least32_t(gf_mul(mds_matrix[i][j], x, 0x169)) << (8 * i);
            r.t[j][x] = w;
        }
    }
    return r;
}

inline constexpr mds_tables mds = make_mds_tables();

// the q permutations for the byte j at every stage of h: the stage keyed by L_3 (256-bit keys),
// by L_2 (192 and 256), by L_1, by L_0, and the last one
inline constexpr const unsigned char* q_stage4[4] = { q1, q0, q0, q1 };
inline constexpr const unsigned char* q_stage3[4] = { q1, q1, q0, q0 };
inline constexpr const unsigned char* q_stage2[4] = { q0, q1, q0, q1 };
inline constexpr const unsigned char* q_stage1[4] = { q0, q0, q1, q1 };
inline constexpr const unsigned char* q_last[4] = { q1, q0, q1, q0 };

inline unsigned int byte_of(uint_least32_t w, unsigned int j) noexcept { return (w >> (8 * j)) & 0xff; }

// the byte j of h before the MDS matrix; l: k words
inline unsigned int h_byte(unsigned int j, unsigned int y, const uint_least32_t* l, unsigned int k) noexcept
{
    if (k == 4) y = q_stage4[j][y] ^ byte_of(l[3], j);
    if (k >= 3) y = q_stage3[j][y] ^ byte_of(l[2], j);
    y = q_stage2[j][y] ^ byte_of(l[1], j);
    y = q_stage1[j][y] ^ byte_of(l[0], j);
    return q_last[j][y];
}

inline uint_least32_t h(uint_least32_t x, const uint_least32_t* l, unsigned int k) noexcept
{
    uint_least32_t r = 0;
    for (unsigned int j = 0; j < 4; ++j) r ^= mds.t[j][h_byte(j, byte_of(x, j), l, k)];
    return r;
}

}

template <typename DerivedT>
class twofish_cipher
{
public:
    inline static constexpr std::endian cipher_endianness() noexcept { return std::endian::little; };
    inline static constexpr size_t block_wsize() noexcept { return 4; } // in words
    inline static constexpr size_t word_size = 32; // in bits
    using word_type = uint_least32_t;

    template <typename QrkT>
    explicit twofish_cipher(QrkT const&) {}

    void expand_key(std::span<const unsigned char> key)
    {
        using namespace twofish_detail;
        const size_t ksz = key.size();
        if (ksz == 0 || ksz > 32) {
            throw std::invalid_argument("twofish: wrong key size, 1 to 32 bytes expected");
        }
        const size_t n = ksz <= 16 ? 16 : (ksz <= 24 ? 24 : 32);
        unsigned char kb[32] = {};
        for (size_t i = 0; i < ksz; ++i) kb[i] = key[i];
        const unsigned int k = static_cast<unsigned int>(n / 8);

        uint_least32_t me[4], mo[4], s[4];
        for (unsigned int i = 0; i < k; ++i) {
            auto word = [&kb](size_t off) {
                return uint_least32_t(kb[off]) | (uint_least32_t(kb[off + 1]) << 8) | (uint_least32_t(kb[off + 2]) << 16) | (uint_least32_t(kb[off + 3]) << 24);
            };
            me[i] = word(8 * i);
            mo[i] = word(8 * i + 4);
            uint_least32_t si = 0;
            for (unsigned int r = 0; r < 4; ++r) {
                unsigned int v = 0;
                for (unsigned int c = 0; c < 8; ++c) v ^= gf_mul(rs_matrix[r][c], kb[8 * i + c], 0x14d);
                si |= uint_least32_t(v) << (8 * r);
            }
            s[k - 1 - i] = si;
        }

        constexpr uint_least32_t rho = 0x01010101;
        for (uint_least32_t i = 0; i < 20; ++i) {
            const uint_least32_t a = h(2 * i * rho, me, k);
            const uint_least32_t b = std::rotl(h((2 * i + 1) * rho, mo, k), 8);
            k_[2 * i] = a + b;
            k_[2 * i + 1] = std::rotl(uint_least32_t(a + 2 * b), 9);
        }

        for (unsigned int j = 0; j < 4; ++j) {
            for (unsigned int x = 0; x < 256; ++x) sb_[j][x] = mds.t[j][h_byte(j, x, s, k)];
        }
    }

    void encrypt_block(const word_type* in, word_type* out) const noexcept
    {
        word_type r0 = in[0] ^ k_[0], r1 = in[1] ^ k_[1], r2 = in[2] ^ k_[2], r3 = in[3] ^ k_[3];
        for (unsigned int r = 0; r < 16; r += 2) {
            word_type t0 = g(r0), t1 = g(std::rotl(r1, 8));
            r2 = std::rotr(word_type(r2 ^ (t0 + t1 + k_[2 * r + 8])), 1);
            r3 = std::rotl(r3, 1) ^ word_type(t0 + 2 * t1 + k_[2 * r + 9]);
            t0 = g(r2); t1 = g(std::rotl(r3, 8));
            r0 = std::rotr(word_type(r0 ^ (t0 + t1 + k_[2 * r + 10])), 1);
            r1 = std::rotl(r1, 1) ^ word_type(t0 + 2 * t1 + k_[2 * r + 11]);
        }
        out[0] = r2 ^ k_[4]; out[1] = r3 ^ k_[5]; out[2] = r0 ^ k_[6]; out[3] = r1 ^ k_[7];
    }

    void decrypt_block(const word_type* in, word_type* out) const noexcept
    {
        word_type r2 = in[0] ^ k_[4], r3 = in[1] ^ k_[5], r0 = in[2] ^ k_[6], r1 = in[3] ^ k_[7];
        for (unsigned int i = 0; i < 16; i += 2) {
            const unsigned int r = 14 - i;
            word_type t0 = g(r2), t1 = g(std::rotl(r3, 8));
            r1 = std::rotr(word_type(r1 ^ (t0 + 2 * t1 + k_[2 * r + 11])), 1);
            r0 = std::rotl(r0, 1) ^ word_type(t0 + t1 + k_[2 * r + 10]);
            t0 = g(r0); t1 = g(std::rotl(r1, 8));
            r3 = std::rotr(word_type(r3 ^ (t0 + 2 * t1 + k_[2 * r + 9])), 1);
            r2 = std::rotl(r2, 1) ^ word_type(t0 + t1 + k_[2 * r + 8]);
        }
        out[0] = r0 ^ k_[0]; out[1] = r1 ^ k_[1]; out[2] = r2 ^ k_[2]; out[3] = r3 ^ k_[3];
    }

    inline size_t calculate_size() const
    {
        return (sizeof(DerivedT) + sizeof(word_type) - 1) & ~(sizeof(word_type) - 1);
    }

private:
    word_type g(word_type x) const noexcept
    {
        return sb_[0][x & 0xff] ^ sb_[1][(x >> 8) & 0xff] ^ sb_[2][(x >> 16) & 0xff] ^ sb_[3][x >> 24];
    }

    word_type k_[40];
    word_type sb_[4][256]; // g for the key: the q chain keyed by S and an MDS column per byte
};

struct twofish_cipher_type_factory
{
    template <typename DerivedT>
    struct apply { using type = twofish_cipher<DerivedT>; };
};

}
