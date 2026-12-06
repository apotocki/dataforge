/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// Camellia (RFC 3713; ISO/IEC 18033-3, NESSIE, CRYPTREC): 128-bit block; 128, 192 or 256-bit key;
// an 18-round (128-bit key) or 24-round Feistel network with FL / FLINV layers every 6 rounds.
// The block is two 64-bit big-endian words D1, D2. Decryption is encryption with the subkeys in
// the reverse order (RFC 3713 2.3.3).

#include <bit>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <utility>

namespace dataforge {

namespace camellia_detail {

inline constexpr unsigned char sbox1[256] = {
    0x70, 0x82, 0x2c, 0xec, 0xb3, 0x27, 0xc0, 0xe5, 0xe4, 0x85, 0x57, 0x35, 0xea, 0x0c, 0xae, 0x41,
    0x23, 0xef, 0x6b, 0x93, 0x45, 0x19, 0xa5, 0x21, 0xed, 0x0e, 0x4f, 0x4e, 0x1d, 0x65, 0x92, 0xbd,
    0x86, 0xb8, 0xaf, 0x8f, 0x7c, 0xeb, 0x1f, 0xce, 0x3e, 0x30, 0xdc, 0x5f, 0x5e, 0xc5, 0x0b, 0x1a,
    0xa6, 0xe1, 0x39, 0xca, 0xd5, 0x47, 0x5d, 0x3d, 0xd9, 0x01, 0x5a, 0xd6, 0x51, 0x56, 0x6c, 0x4d,
    0x8b, 0x0d, 0x9a, 0x66, 0xfb, 0xcc, 0xb0, 0x2d, 0x74, 0x12, 0x2b, 0x20, 0xf0, 0xb1, 0x84, 0x99,
    0xdf, 0x4c, 0xcb, 0xc2, 0x34, 0x7e, 0x76, 0x05, 0x6d, 0xb7, 0xa9, 0x31, 0xd1, 0x17, 0x04, 0xd7,
    0x14, 0x58, 0x3a, 0x61, 0xde, 0x1b, 0x11, 0x1c, 0x32, 0x0f, 0x9c, 0x16, 0x53, 0x18, 0xf2, 0x22,
    0xfe, 0x44, 0xcf, 0xb2, 0xc3, 0xb5, 0x7a, 0x91, 0x24, 0x08, 0xe8, 0xa8, 0x60, 0xfc, 0x69, 0x50,
    0xaa, 0xd0, 0xa0, 0x7d, 0xa1, 0x89, 0x62, 0x97, 0x54, 0x5b, 0x1e, 0x95, 0xe0, 0xff, 0x64, 0xd2,
    0x10, 0xc4, 0x00, 0x48, 0xa3, 0xf7, 0x75, 0xdb, 0x8a, 0x03, 0xe6, 0xda, 0x09, 0x3f, 0xdd, 0x94,
    0x87, 0x5c, 0x83, 0x02, 0xcd, 0x4a, 0x90, 0x33, 0x73, 0x67, 0xf6, 0xf3, 0x9d, 0x7f, 0xbf, 0xe2,
    0x52, 0x9b, 0xd8, 0x26, 0xc8, 0x37, 0xc6, 0x3b, 0x81, 0x96, 0x6f, 0x4b, 0x13, 0xbe, 0x63, 0x2e,
    0xe9, 0x79, 0xa7, 0x8c, 0x9f, 0x6e, 0xbc, 0x8e, 0x29, 0xf5, 0xf9, 0xb6, 0x2f, 0xfd, 0xb4, 0x59,
    0x78, 0x98, 0x06, 0x6a, 0xe7, 0x46, 0x71, 0xba, 0xd4, 0x25, 0xab, 0x42, 0x88, 0xa2, 0x8d, 0xfa,
    0x72, 0x07, 0xb9, 0x55, 0xf8, 0xee, 0xac, 0x0a, 0x36, 0x49, 0x2a, 0x68, 0x3c, 0x38, 0xf1, 0xa4,
    0x40, 0x28, 0xd3, 0x7b, 0xbb, 0xc9, 0x43, 0xc1, 0x15, 0xe3, 0xad, 0xf4, 0x77, 0xc7, 0x80, 0x9e,
};

inline constexpr uint_least64_t sigma[6] = {
    0xa09e667f3bcc908bull, 0xb67ae8584caa73b2ull, 0xc6ef372fe94f82beull,
    0x54ff53a5f1d36f1cull, 0x10e527fade682d1dull, 0xb05688c2b3e6c1fdull
};

inline unsigned char rotl8(unsigned char v, int n) noexcept
{
    return static_cast<unsigned char>((v << n) | (v >> (8 - n)));
}

inline uint_least32_t rotl32(uint_least32_t v, int n) noexcept
{
    return ((v << n) | (v >> (32 - n))) & 0xffffffff;
}

inline uint_least64_t f(uint_least64_t in, uint_least64_t ke) noexcept
{
    const uint_least64_t x = in ^ ke;
    unsigned char t[8];
    for (int i = 0; i < 8; ++i) t[i] = static_cast<unsigned char>(x >> (56 - 8 * i));
    // SBOX1, SBOX2, SBOX3, SBOX4, SBOX2, SBOX3, SBOX4, SBOX1
    // SBOX2[x] = SBOX1[x] <<< 1, SBOX3[x] = SBOX1[x] <<< 7, SBOX4[x] = SBOX1[x <<< 1]
    const unsigned char t1 = sbox1[t[0]];
    const unsigned char t2 = rotl8(sbox1[t[1]], 1);
    const unsigned char t3 = rotl8(sbox1[t[2]], 7);
    const unsigned char t4 = sbox1[rotl8(t[3], 1)];
    const unsigned char t5 = rotl8(sbox1[t[4]], 1);
    const unsigned char t6 = rotl8(sbox1[t[5]], 7);
    const unsigned char t7 = sbox1[rotl8(t[6], 1)];
    const unsigned char t8 = sbox1[t[7]];
    const unsigned char y[8] = {
        static_cast<unsigned char>(t1 ^ t3 ^ t4 ^ t6 ^ t7 ^ t8),
        static_cast<unsigned char>(t1 ^ t2 ^ t4 ^ t5 ^ t7 ^ t8),
        static_cast<unsigned char>(t1 ^ t2 ^ t3 ^ t5 ^ t6 ^ t8),
        static_cast<unsigned char>(t2 ^ t3 ^ t4 ^ t5 ^ t6 ^ t7),
        static_cast<unsigned char>(t1 ^ t2 ^ t6 ^ t7 ^ t8),
        static_cast<unsigned char>(t2 ^ t3 ^ t5 ^ t7 ^ t8),
        static_cast<unsigned char>(t3 ^ t4 ^ t5 ^ t6 ^ t8),
        static_cast<unsigned char>(t1 ^ t4 ^ t5 ^ t6 ^ t7)
    };
    uint_least64_t r = 0;
    for (int i = 0; i < 8; ++i) r = (r << 8) | y[i];
    return r;
}

inline uint_least64_t fl(uint_least64_t in, uint_least64_t ke) noexcept
{
    uint_least32_t x1 = static_cast<uint_least32_t>(in >> 32), x2 = static_cast<uint_least32_t>(in & 0xffffffff);
    const uint_least32_t k1 = static_cast<uint_least32_t>(ke >> 32), k2 = static_cast<uint_least32_t>(ke & 0xffffffff);
    x2 ^= rotl32(x1 & k1, 1);
    x1 ^= (x2 | k2);
    return (uint_least64_t(x1) << 32) | x2;
}

inline uint_least64_t flinv(uint_least64_t in, uint_least64_t ke) noexcept
{
    uint_least32_t y1 = static_cast<uint_least32_t>(in >> 32), y2 = static_cast<uint_least32_t>(in & 0xffffffff);
    const uint_least32_t k1 = static_cast<uint_least32_t>(ke >> 32), k2 = static_cast<uint_least32_t>(ke & 0xffffffff);
    y1 ^= (y2 | k2);
    y2 ^= rotl32(y1 & k1, 1);
    return (uint_least64_t(y1) << 32) | y2;
}

// a 128-bit value as (hi, lo)
struct u128 { uint_least64_t hi, lo; };

inline u128 rotl128(u128 v, unsigned int n) noexcept
{
    n &= 127;
    if (n >= 64) {
        std::swap(v.hi, v.lo);
        n -= 64;
    }
    if (!n) return v;
    return { (v.hi << n) | (v.lo >> (64 - n)), (v.lo << n) | (v.hi >> (64 - n)) };
}

// the subkeys in the order they are used: kw1, kw2, then for every 6 rounds k.. and, between
// the groups, ke (FL), ke (FLINV); then kw3, kw4
struct schedule
{
    uint_least64_t kw[4];
    uint_least64_t k[24];
    uint_least64_t ke[6];
    unsigned int nrounds; // 18 or 24
};

inline void crypt(schedule const& s, const uint_least64_t* in, uint_least64_t* out) noexcept
{
    uint_least64_t d1 = in[0] ^ s.kw[0], d2 = in[1] ^ s.kw[1];
    for (unsigned int r = 0; r < s.nrounds; r += 2) {
        if (r && r % 6 == 0) {
            d1 = fl(d1, s.ke[r / 3 - 2]);
            d2 = flinv(d2, s.ke[r / 3 - 1]);
        }
        d2 ^= f(d1, s.k[r]);
        d1 ^= f(d2, s.k[r + 1]);
    }
    out[0] = d2 ^ s.kw[2];
    out[1] = d1 ^ s.kw[3];
}

}

template <typename DerivedT>
class camellia_cipher
{
public:
    inline static constexpr std::endian cipher_endianness() noexcept { return std::endian::big; };
    inline static constexpr size_t block_wsize() noexcept { return 2; } // in words
    inline static constexpr size_t word_size = 64; // in bits
    using word_type = uint_least64_t;

    template <typename QrkT>
    explicit camellia_cipher(QrkT const&) {}

    void expand_key(std::span<const unsigned char> key)
    {
        using namespace camellia_detail;
        const size_t ksz = key.size();
        if (ksz != 16 && ksz != 24 && ksz != 32) {
            throw std::invalid_argument("camellia: wrong key size, 16, 24 or 32 bytes expected");
        }
        auto load = [&key](size_t off) {
            uint_least64_t v = 0;
            for (size_t i = 0; i < 8; ++i) v = (v << 8) | key[off + i];
            return v;
        };
        u128 kl{ load(0), load(8) }, kr{ 0, 0 };
        if (ksz == 24) {
            kr.hi = load(16);
            kr.lo = ~kr.hi;
        } else if (ksz == 32) {
            kr = { load(16), load(24) };
        }

        uint_least64_t d1 = kl.hi ^ kr.hi, d2 = kl.lo ^ kr.lo;
        d2 ^= f(d1, sigma[0]);
        d1 ^= f(d2, sigma[1]);
        d1 ^= kl.hi;
        d2 ^= kl.lo;
        d2 ^= f(d1, sigma[2]);
        d1 ^= f(d2, sigma[3]);
        const u128 ka{ d1, d2 };
        d1 = ka.hi ^ kr.hi;
        d2 = ka.lo ^ kr.lo;
        d2 ^= f(d1, sigma[4]);
        d1 ^= f(d2, sigma[5]);
        const u128 kb{ d1, d2 };

        schedule& e = enc_;
        auto hi = [](u128 v, unsigned int n) { return rotl128(v, n).hi; };
        auto lo = [](u128 v, unsigned int n) { return rotl128(v, n).lo; };
        if (ksz == 16) {
            e.nrounds = 18;
            e.kw[0] = hi(kl, 0); e.kw[1] = lo(kl, 0);
            e.k[0] = hi(ka, 0); e.k[1] = lo(ka, 0);
            e.k[2] = hi(kl, 15); e.k[3] = lo(kl, 15);
            e.k[4] = hi(ka, 15); e.k[5] = lo(ka, 15);
            e.ke[0] = hi(ka, 30); e.ke[1] = lo(ka, 30);
            e.k[6] = hi(kl, 45); e.k[7] = lo(kl, 45);
            e.k[8] = hi(ka, 45); e.k[9] = lo(kl, 60);
            e.k[10] = hi(ka, 60); e.k[11] = lo(ka, 60);
            e.ke[2] = hi(kl, 77); e.ke[3] = lo(kl, 77);
            e.k[12] = hi(kl, 94); e.k[13] = lo(kl, 94);
            e.k[14] = hi(ka, 94); e.k[15] = lo(ka, 94);
            e.k[16] = hi(kl, 111); e.k[17] = lo(kl, 111);
            e.kw[2] = hi(ka, 111); e.kw[3] = lo(ka, 111);
        } else {
            e.nrounds = 24;
            e.kw[0] = hi(kl, 0); e.kw[1] = lo(kl, 0);
            e.k[0] = hi(kb, 0); e.k[1] = lo(kb, 0);
            e.k[2] = hi(kr, 15); e.k[3] = lo(kr, 15);
            e.k[4] = hi(ka, 15); e.k[5] = lo(ka, 15);
            e.ke[0] = hi(kr, 30); e.ke[1] = lo(kr, 30);
            e.k[6] = hi(kb, 30); e.k[7] = lo(kb, 30);
            e.k[8] = hi(kl, 45); e.k[9] = lo(kl, 45);
            e.k[10] = hi(ka, 45); e.k[11] = lo(ka, 45);
            e.ke[2] = hi(kl, 60); e.ke[3] = lo(kl, 60);
            e.k[12] = hi(kr, 60); e.k[13] = lo(kr, 60);
            e.k[14] = hi(kb, 60); e.k[15] = lo(kb, 60);
            e.k[16] = hi(kl, 77); e.k[17] = lo(kl, 77);
            e.ke[4] = hi(ka, 77); e.ke[5] = lo(ka, 77);
            e.k[18] = hi(kr, 94); e.k[19] = lo(kr, 94);
            e.k[20] = hi(ka, 94); e.k[21] = lo(ka, 94);
            e.k[22] = hi(kl, 111); e.k[23] = lo(kl, 111);
            e.kw[2] = hi(kb, 111); e.kw[3] = lo(kb, 111);
        }

        // decryption: the subkeys reversed (kw1 <-> kw3, kw2 <-> kw4, k_i <-> k_{n+1-i}, ke_i <-> ke_{m+1-i})
        schedule& d = dec_;
        const unsigned int n = e.nrounds, m = n / 3 - 2;
        d.nrounds = n;
        d.kw[0] = e.kw[2]; d.kw[1] = e.kw[3]; d.kw[2] = e.kw[0]; d.kw[3] = e.kw[1];
        for (unsigned int i = 0; i < n; ++i) d.k[i] = e.k[n - 1 - i];
        for (unsigned int i = 0; i < m; ++i) d.ke[i] = e.ke[m - 1 - i];
    }

    void encrypt_block(const word_type* in, word_type* out) noexcept { camellia_detail::crypt(enc_, in, out); }
    void decrypt_block(const word_type* in, word_type* out) noexcept { camellia_detail::crypt(dec_, in, out); }

    inline size_t calculate_size() const
    {
        return (sizeof(DerivedT) + sizeof(word_type) - 1) & ~(sizeof(word_type) - 1);
    }

private:
    camellia_detail::schedule enc_, dec_;
};

struct camellia_cipher_type_factory
{
    template <typename DerivedT>
    struct apply { using type = camellia_cipher<DerivedT>; };
};

}
