/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/

// Kuznyechik, GOST R 34.12-2015, https://datatracker.ietf.org/doc/rfc7801/
//
//   E(a) = X[K_10] LSX[K_9] ... LSX[K_1] (a)
//   X: xor with the round key; S: the substitution pi on every byte;
//   L = R^16, R(a_15..a_0) = (l(a_15..a_0), a_15..a_1),
//   l = 148 a_15 + 32 a_14 + 133 a_13 + 16 a_12 + 194 a_11 + 192 a_10 + a_9 + 251 a_8
//     + a_7 + 192 a_6 + 194 a_5 + 16 a_4 + 133 a_3 + 32 a_2 + 148 a_1 + a_0
//   in GF(2^8) modulo x^8 + x^7 + x^6 + x + 1.
//
// L is linear over GF(2^8), so LS is a sum of 16 table lookups (one per input byte);
// the tables are built once, on first use (2 x 64 KiB).
// Decryption: z = L^-1(c ^ K_10); z = L^-1 S^-1 (z) ^ L^-1(K_i) for i = 9..2;
// a = S^-1(z) ^ K_1.

#include <stdexcept>

#include "../utility/data_ops.hpp"

namespace dataforge::kuznyechik_detail {

inline constexpr unsigned char pi[256] = {
    0xfc, 0xee, 0xdd, 0x11, 0xcf, 0x6e, 0x31, 0x16, 0xfb, 0xc4, 0xfa, 0xda, 0x23, 0xc5, 0x04, 0x4d,
    0xe9, 0x77, 0xf0, 0xdb, 0x93, 0x2e, 0x99, 0xba, 0x17, 0x36, 0xf1, 0xbb, 0x14, 0xcd, 0x5f, 0xc1,
    0xf9, 0x18, 0x65, 0x5a, 0xe2, 0x5c, 0xef, 0x21, 0x81, 0x1c, 0x3c, 0x42, 0x8b, 0x01, 0x8e, 0x4f,
    0x05, 0x84, 0x02, 0xae, 0xe3, 0x6a, 0x8f, 0xa0, 0x06, 0x0b, 0xed, 0x98, 0x7f, 0xd4, 0xd3, 0x1f,
    0xeb, 0x34, 0x2c, 0x51, 0xea, 0xc8, 0x48, 0xab, 0xf2, 0x2a, 0x68, 0xa2, 0xfd, 0x3a, 0xce, 0xcc,
    0xb5, 0x70, 0x0e, 0x56, 0x08, 0x0c, 0x76, 0x12, 0xbf, 0x72, 0x13, 0x47, 0x9c, 0xb7, 0x5d, 0x87,
    0x15, 0xa1, 0x96, 0x29, 0x10, 0x7b, 0x9a, 0xc7, 0xf3, 0x91, 0x78, 0x6f, 0x9d, 0x9e, 0xb2, 0xb1,
    0x32, 0x75, 0x19, 0x3d, 0xff, 0x35, 0x8a, 0x7e, 0x6d, 0x54, 0xc6, 0x80, 0xc3, 0xbd, 0x0d, 0x57,
    0xdf, 0xf5, 0x24, 0xa9, 0x3e, 0xa8, 0x43, 0xc9, 0xd7, 0x79, 0xd6, 0xf6, 0x7c, 0x22, 0xb9, 0x03,
    0xe0, 0x0f, 0xec, 0xde, 0x7a, 0x94, 0xb0, 0xbc, 0xdc, 0xe8, 0x28, 0x50, 0x4e, 0x33, 0x0a, 0x4a,
    0xa7, 0x97, 0x60, 0x73, 0x1e, 0x00, 0x62, 0x44, 0x1a, 0xb8, 0x38, 0x82, 0x64, 0x9f, 0x26, 0x41,
    0xad, 0x45, 0x46, 0x92, 0x27, 0x5e, 0x55, 0x2f, 0x8c, 0xa3, 0xa5, 0x7d, 0x69, 0xd5, 0x95, 0x3b,
    0x07, 0x58, 0xb3, 0x40, 0x86, 0xac, 0x1d, 0xf7, 0x30, 0x37, 0x6b, 0xe4, 0x88, 0xd9, 0xe7, 0x89,
    0xe1, 0x1b, 0x83, 0x49, 0x4c, 0x3f, 0xf8, 0xfe, 0x8d, 0x53, 0xaa, 0x90, 0xca, 0xd8, 0x85, 0x61,
    0x20, 0x71, 0x67, 0xa4, 0x2d, 0x2b, 0x09, 0x5b, 0xcb, 0x9b, 0x25, 0xd0, 0xbe, 0xe5, 0x6c, 0x52,
    0x59, 0xa6, 0x74, 0xd2, 0xe6, 0xf4, 0xb4, 0xc0, 0xd1, 0x66, 0xaf, 0xc2, 0x39, 0x4b, 0x63, 0xb6,
};

inline constexpr unsigned char lcoef[16] = { 148, 32, 133, 16, 194, 192, 1, 251, 1, 192, 194, 16, 133, 32, 148, 1 };

inline unsigned char gf_mul(unsigned char a, unsigned char b) noexcept
{
    unsigned r = 0, x = a;
    for (; b; b >>= 1) {
        if (b & 1) r ^= x;
        x <<= 1;
        if (x & 0x100) x ^= 0x1c3;
    }
    return static_cast<unsigned char>(r);
}

// a[0] is a_15
inline void l_transform(unsigned char* a) noexcept
{
    for (int r = 0; r < 16; ++r) {
        unsigned char t = 0;
        for (int i = 0; i < 16; ++i) t ^= gf_mul(a[i], lcoef[i]);
        for (int i = 15; i > 0; --i) a[i] = a[i - 1];
        a[0] = t;
    }
}

inline void l_inverse(unsigned char* a) noexcept
{
    for (int r = 0; r < 16; ++r) {
        unsigned char t = a[0];
        for (int i = 0; i < 15; ++i) {
            a[i] = a[i + 1];
            t ^= gf_mul(a[i], lcoef[i]);
        }
        a[15] = t; // the coefficient of a_0 is 1
    }
}

inline void pack(const unsigned char* a, uint_least64_t* w) noexcept
{
    w[0] = w[1] = 0;
    for (int i = 0; i < 16; ++i) {
        w[i >> 3] |= static_cast<uint_least64_t>(a[i]) << (56 - 8 * (i & 7));
    }
}

inline unsigned byte_at(const uint_least64_t* w, int i) noexcept
{
    return static_cast<unsigned>(w[i >> 3] >> (56 - 8 * (i & 7))) & 0xff;
}

struct tables_t
{
    uint_least64_t ls[16][256][2];  // ls[j][b] = L(pi(b) at position j)
    uint_least64_t ils[16][256][2]; // ils[j][b] = L^-1(pi^-1(b) at position j)
    unsigned char pi_inv[256];

    tables_t() noexcept
    {
        for (int b = 0; b < 256; ++b) pi_inv[pi[b]] = static_cast<unsigned char>(b);
        unsigned char lm[16][16], ilm[16][16]; // the columns of L and L^-1
        for (int j = 0; j < 16; ++j) {
            for (int k = 0; k < 16; ++k) lm[j][k] = ilm[j][k] = (j == k);
            l_transform(lm[j]);
            l_inverse(ilm[j]);
        }
        for (int j = 0; j < 16; ++j) {
            for (int b = 0; b < 256; ++b) {
                unsigned char v[16], iv[16];
                for (int k = 0; k < 16; ++k) {
                    v[k] = gf_mul(pi[b], lm[j][k]);
                    iv[k] = gf_mul(pi_inv[b], ilm[j][k]);
                }
                pack(v, ls[j][b]);
                pack(iv, ils[j][b]);
            }
        }
    }
};

inline tables_t const& tables()
{
    static const tables_t t;
    return t;
}

// out = sum over j of tbl[j][byte j of in]
inline void lookup(const uint_least64_t (&tbl)[16][256][2], const uint_least64_t* in, uint_least64_t* out) noexcept
{
    uint_least64_t r0 = 0, r1 = 0;
    for (int j = 0; j < 16; ++j) {
        auto const& e = tbl[j][byte_at(in, j)];
        r0 ^= e[0];
        r1 ^= e[1];
    }
    out[0] = r0;
    out[1] = r1;
}

}

namespace dataforge {

template <typename DerivedT>
template <typename QrkT>
kuznyechik_cipher<DerivedT>::kuznyechik_cipher(QrkT const&)
{
    kuznyechik_detail::tables();
}

template <typename DerivedT>
void kuznyechik_cipher<DerivedT>::expand_key(std::span<const unsigned char> key)
{
    using namespace kuznyechik_detail;
    if (key.size() != 32) {
        throw std::invalid_argument("kuznyechik: wrong key size, 32 bytes expected");
    }
    auto const& t = tables();
    pack(key.data(), ek_[0]);
    pack(key.data() + 16, ek_[1]);
    word_type a1[2] = { ek_[0][0], ek_[0][1] }, a0[2] = { ek_[1][0], ek_[1][1] };
    for (int i = 1; i <= 32; ++i) {
        // C_i = L(Vec_128(i)); F[C](a1, a0) = (LSX[C](a1) ^ a0, a1)
        unsigned char cb[16] = {};
        cb[15] = static_cast<unsigned char>(i);
        l_transform(cb);
        word_type c[2], x[2], y[2];
        pack(cb, c);
        x[0] = a1[0] ^ c[0];
        x[1] = a1[1] ^ c[1];
        lookup(t.ls, x, y);
        y[0] ^= a0[0];
        y[1] ^= a0[1];
        a0[0] = a1[0]; a0[1] = a1[1];
        a1[0] = y[0]; a1[1] = y[1];
        if ((i & 7) == 0) {
            const int k = i / 4; // K_{k+1}, K_{k+2}
            ek_[k][0] = a1[0]; ek_[k][1] = a1[1];
            ek_[k + 1][0] = a0[0]; ek_[k + 1][1] = a0[1];
        }
    }
    for (int k = 0; k < 10; ++k) {
        dk_[k][0] = ek_[k][0];
        dk_[k][1] = ek_[k][1];
        if (k && k < 9) {
            unsigned char b[16];
            for (int j = 0; j < 16; ++j) b[j] = static_cast<unsigned char>(byte_at(ek_[k], j));
            l_inverse(b);
            pack(b, dk_[k]);
        }
    }
}

template <typename DerivedT>
void kuznyechik_cipher<DerivedT>::encrypt_block(const word_type* in, word_type* out) noexcept
{
    using namespace kuznyechik_detail;
    auto const& t = tables();
    word_type x[2] = { in[0], in[1] };
    for (int k = 0; k < 9; ++k) {
        x[0] ^= ek_[k][0];
        x[1] ^= ek_[k][1];
        lookup(t.ls, x, x);
    }
    out[0] = x[0] ^ ek_[9][0];
    out[1] = x[1] ^ ek_[9][1];
}

template <typename DerivedT>
void kuznyechik_cipher<DerivedT>::decrypt_block(const word_type* in, word_type* out) noexcept
{
    using namespace kuznyechik_detail;
    auto const& t = tables();
    word_type x[2] = { in[0] ^ dk_[9][0], in[1] ^ dk_[9][1] };
    // z = L^-1(x): ils applied to pi(x), since ils includes pi^-1
    unsigned char sb[16];
    for (int j = 0; j < 16; ++j) sb[j] = pi[byte_at(x, j)];
    pack(sb, x);
    lookup(t.ils, x, x);
    for (int k = 8; k > 0; --k) {
        lookup(t.ils, x, x);
        x[0] ^= dk_[k][0];
        x[1] ^= dk_[k][1];
    }
    for (int j = 0; j < 16; ++j) sb[j] = t.pi_inv[byte_at(x, j)];
    pack(sb, out);
    out[0] ^= dk_[0][0];
    out[1] ^= dk_[0][1];
}

}
