/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// Serpent (Anderson, Biham, Knudsen, 1998), the bitslice description: 128-bit block, keys up to 256 bits,
// 32 rounds. The byte order is the one of NESSIE, Botan, Crypto++, libgcrypt and Linux: the block and the
// key are little-endian 32-bit words.
//
//   key: padded to 256 bits with a 1 bit (the byte 0x01) and zeros; w_{-8..-1} = the key words,
//        w_i = (w_{i-8} ^ w_{i-5} ^ w_{i-3} ^ w_{i-1} ^ 0x9e3779b9 ^ i) <<< 11, i = 0..131
//   round keys: K_i = S_{(3 - i) mod 8}(w_{4i}, .., w_{4i+3}), i = 0..32
//   round r = 0..31: B = S_{r mod 8}(B ^ K_r), then LT(B), the last round B ^= K_32 instead
//   S boxes are applied bitsliced: bit j of X0..X3 is the 4-bit input j (X0 the least significant)
//   LT: X0 <<<= 13, X2 <<<= 3, X1 ^= X0 ^ X2, X3 ^= X2 ^ (X0 << 3), X1 <<<= 1, X3 <<<= 7,
//       X0 ^= X1 ^ X3, X2 ^= X3 ^ (X1 << 7), X0 <<<= 5, X2 <<<= 22
//
// An S box is evaluated through its algebraic normal form (computed at compile time from the table):
// every output bit is the XOR of products of the input words, with no table lookups.

#include <bit>
#include <cstdint>
#include <span>
#include <stdexcept>

namespace dataforge {

namespace serpent_detail {

inline constexpr unsigned char sbox[8][16] = {
    { 3, 8, 15, 1, 10, 6, 5, 11, 14, 13, 4, 2, 7, 0, 9, 12 },
    { 15, 12, 2, 7, 9, 0, 5, 10, 1, 11, 14, 8, 6, 13, 3, 4 },
    { 8, 6, 7, 9, 3, 12, 10, 15, 13, 1, 14, 4, 0, 11, 5, 2 },
    { 0, 15, 11, 8, 12, 9, 6, 3, 13, 1, 2, 4, 10, 7, 5, 14 },
    { 1, 15, 8, 3, 12, 0, 11, 6, 2, 5, 4, 10, 9, 14, 7, 13 },
    { 15, 5, 2, 11, 4, 10, 9, 12, 0, 3, 14, 8, 13, 6, 7, 1 },
    { 7, 2, 12, 5, 8, 4, 6, 11, 14, 9, 1, 15, 13, 3, 10, 0 },
    { 1, 13, 15, 0, 14, 8, 2, 11, 7, 4, 12, 10, 9, 3, 5, 6 },
};

// anf[b]: bit m set if the monomial prod_{j in m} x_j is in the output bit b
struct anf_t { uint_least16_t anf[4]; };

constexpr anf_t make_anf(const unsigned char (&s)[16]) noexcept
{
    anf_t r{};
    for (unsigned int b = 0; b < 4; ++b) {
        unsigned char f[16] = {};
        for (unsigned int x = 0; x < 16; ++x) f[x] = (s[x] >> b) & 1;
        for (unsigned int i = 0; i < 4; ++i) {
            for (unsigned int x = 0; x < 16; ++x) {
                if (x & (1u << i)) f[x] ^= f[x ^ (1u << i)];
            }
        }
        uint_least16_t m = 0;
        for (unsigned int x = 0; x < 16; ++x) m |= uint_least16_t(f[x] << x);
        r.anf[b] = m;
    }
    return r;
}

struct anf_set { anf_t s[8]; };

constexpr anf_set make_anf_set(bool inverse) noexcept
{
    anf_set r{};
    for (unsigned int n = 0; n < 8; ++n) {
        unsigned char t[16] = {};
        for (unsigned int x = 0; x < 16; ++x) {
            if (inverse) t[sbox[n][x]] = static_cast<unsigned char>(x);
            else t[x] = sbox[n][x];
        }
        r.s[n] = make_anf(t);
    }
    return r;
}

inline constexpr anf_set forward = make_anf_set(false);
inline constexpr anf_set inverse = make_anf_set(true);

inline void apply(anf_t const& a, uint_least32_t* x) noexcept
{
    uint_least32_t mono[16];
    mono[0] = 0xffffffff;
    for (unsigned int m = 1; m < 16; ++m) {
        mono[m] = mono[m & (m - 1)] & x[std::countr_zero(m)];
    }
    for (unsigned int b = 0; b < 4; ++b) {
        uint_least32_t y = 0;
        for (unsigned int m = 0; m < 16; ++m) {
            if ((a.anf[b] >> m) & 1) y ^= mono[m];
        }
        x[b] = y;
    }
}

inline void lt(uint_least32_t* x) noexcept
{
    x[0] = std::rotl(x[0], 13);
    x[2] = std::rotl(x[2], 3);
    x[1] ^= x[0] ^ x[2];
    x[3] ^= x[2] ^ uint_least32_t(x[0] << 3);
    x[1] = std::rotl(x[1], 1);
    x[3] = std::rotl(x[3], 7);
    x[0] ^= x[1] ^ x[3];
    x[2] ^= x[3] ^ uint_least32_t(x[1] << 7);
    x[0] = std::rotl(x[0], 5);
    x[2] = std::rotl(x[2], 22);
}

inline void lt_inverse(uint_least32_t* x) noexcept
{
    x[2] = std::rotr(x[2], 22);
    x[0] = std::rotr(x[0], 5);
    x[2] ^= x[3] ^ uint_least32_t(x[1] << 7);
    x[0] ^= x[1] ^ x[3];
    x[3] = std::rotr(x[3], 7);
    x[1] = std::rotr(x[1], 1);
    x[3] ^= x[2] ^ uint_least32_t(x[0] << 3);
    x[1] ^= x[0] ^ x[2];
    x[2] = std::rotr(x[2], 3);
    x[0] = std::rotr(x[0], 13);
}

inline void xor_key(uint_least32_t* x, const uint_least32_t* k) noexcept
{
    x[0] ^= k[0]; x[1] ^= k[1]; x[2] ^= k[2]; x[3] ^= k[3];
}

// eight rounds starting with the round base (a multiple of 8): the S box index is a constant
template <unsigned int N>
inline void encrypt_round(uint_least32_t* x, const uint_least32_t (*k)[4], unsigned int base) noexcept
{
    const unsigned int r = base + N;
    xor_key(x, k[r]);
    apply(forward.s[N], x);
    if (r < 31) lt(x);
    else xor_key(x, k[32]);
}

template <unsigned int N>
inline void decrypt_round(uint_least32_t* x, const uint_least32_t (*k)[4], unsigned int base) noexcept
{
    const unsigned int r = base + N;
    if (r < 31) lt_inverse(x);
    else xor_key(x, k[32]);
    apply(inverse.s[N], x);
    xor_key(x, k[r]);
}

}

template <typename DerivedT>
class serpent_cipher
{
public:
    inline static constexpr std::endian cipher_endianness() noexcept { return std::endian::little; };
    inline static constexpr size_t block_wsize() noexcept { return 4; } // in words
    inline static constexpr size_t word_size = 32; // in bits
    using word_type = uint_least32_t;

    template <typename QrkT>
    explicit serpent_cipher(QrkT const&) {}

    void expand_key(std::span<const unsigned char> key)
    {
        using namespace serpent_detail;
        const size_t ksz = key.size();
        if (ksz > 32) {
            throw std::invalid_argument("serpent: wrong key size, up to 32 bytes expected");
        }
        unsigned char kb[32] = {};
        for (size_t i = 0; i < ksz; ++i) kb[i] = key[i];
        if (ksz < 32) kb[ksz] = 0x01;

        uint_least32_t w[140];
        for (unsigned int i = 0; i < 8; ++i) {
            w[i] = uint_least32_t(kb[4 * i]) | (uint_least32_t(kb[4 * i + 1]) << 8) | (uint_least32_t(kb[4 * i + 2]) << 16) | (uint_least32_t(kb[4 * i + 3]) << 24);
        }
        for (unsigned int i = 0; i < 132; ++i) {
            w[i + 8] = std::rotl(uint_least32_t(w[i] ^ w[i + 3] ^ w[i + 5] ^ w[i + 7] ^ 0x9e3779b9 ^ i), 11);
        }
        for (unsigned int i = 0; i < 33; ++i) {
            for (unsigned int j = 0; j < 4; ++j) k_[i][j] = w[8 + 4 * i + j];
            apply(forward.s[(35 - i) % 8], k_[i]);
        }
    }

    void encrypt_block(const word_type* in, word_type* out) const noexcept
    {
        using namespace serpent_detail;
        word_type x[4] = { in[0], in[1], in[2], in[3] };
        for (unsigned int base = 0; base < 32; base += 8) {
            encrypt_round<0>(x, k_, base); encrypt_round<1>(x, k_, base);
            encrypt_round<2>(x, k_, base); encrypt_round<3>(x, k_, base);
            encrypt_round<4>(x, k_, base); encrypt_round<5>(x, k_, base);
            encrypt_round<6>(x, k_, base); encrypt_round<7>(x, k_, base);
        }
        out[0] = x[0]; out[1] = x[1]; out[2] = x[2]; out[3] = x[3];
    }

    void decrypt_block(const word_type* in, word_type* out) const noexcept
    {
        using namespace serpent_detail;
        word_type x[4] = { in[0], in[1], in[2], in[3] };
        for (unsigned int i = 0; i < 32; i += 8) {
            const unsigned int base = 24 - i;
            decrypt_round<7>(x, k_, base); decrypt_round<6>(x, k_, base);
            decrypt_round<5>(x, k_, base); decrypt_round<4>(x, k_, base);
            decrypt_round<3>(x, k_, base); decrypt_round<2>(x, k_, base);
            decrypt_round<1>(x, k_, base); decrypt_round<0>(x, k_, base);
        }
        out[0] = x[0]; out[1] = x[1]; out[2] = x[2]; out[3] = x[3];
    }

    inline size_t calculate_size() const
    {
        return (sizeof(DerivedT) + sizeof(word_type) - 1) & ~(sizeof(word_type) - 1);
    }

private:
    word_type k_[33][4];
};

struct serpent_cipher_type_factory
{
    template <typename DerivedT>
    struct apply { using type = serpent_cipher<DerivedT>; };
};

}
