/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// SIMON and SPECK (Beaulieu, Shors, Smith, Treatman-Clark, Weeks, Wingers, "The SIMON and SPECK
// Families of Lightweight Block Ciphers", 2013; ISO/IEC 29167-21/22), all the ten sizes:
//
//   block  word  key (bytes)       SIMON rounds     SPECK rounds
//    32     16   8                 32               22
//    48     24   9, 12             36, 36           22, 23
//    64     32   12, 16            42, 44           26, 27
//    96     48   12, 18            52, 54           28, 29
//   128     64   16, 24, 32        68, 69, 72       32, 33, 34
//
// The byte order is that of the reference implementation (and Crypto++, the Linux kernel): the
// words are little-endian, the block is (y, x), the key (k_0, l_0, l_1, ...); the paper prints the
// words most significant first, in the reverse order.
//
//   SPECK round:  x = (x >>> a + y) ^ k,  y = y <<< b ^ x       (a, b = 8, 3; 7, 2 for 16-bit words)
//   SPECK keys:   l_{i+m-1} = (k_i + l_i >>> a) ^ i,  k_{i+1} = k_i <<< b ^ l_{i+m-1}
//   SIMON round:  (x, y) = (y ^ f(x) ^ k, x),  f(x) = (x <<< 1 & x <<< 8) ^ x <<< 2
//   SIMON keys:   k_i = ~k_{i-m} ^ 3 ^ z_j[(i-m) mod 62] ^ t ^ t >>> 1, t = k_{i-1} >>> 3 (^ k_{i-3} if m = 4)

#include <bit>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <string>
#include <type_traits>

namespace dataforge {

namespace simon_speck_detail {

template <size_t N>
using word_t = std::conditional_t<N == 16, uint_least16_t, std::conditional_t<N <= 32, uint_least32_t, uint_least64_t>>;

// the low N bits (the word type may be wider)
template <size_t N, typename W>
inline W mask(W v) noexcept
{
    if constexpr (N == sizeof(W) * 8) return v;
    else return v & W((uint_least64_t{ 1 } << N) - 1);
}

// 0 < r < N
template <size_t N, typename W>
inline W rol(W v, unsigned int r) noexcept { return mask<N>(W((v << r) | (v >> (N - r)))); }

template <size_t N, typename W>
inline W ror(W v, unsigned int r) noexcept { return rol<N>(v, N - r); }

// the key words, little-endian
template <size_t N>
inline size_t load_key(std::span<const unsigned char> key, word_t<N>* k) noexcept
{
    constexpr size_t wb = N / 8;
    const size_t m = key.size() / wb;
    for (size_t i = 0; i < m; ++i) {
        word_t<N> w = 0;
        for (size_t b = wb; b > 0; --b) w = (w << 8) | key[wb * i + b - 1];
        k[i] = w;
    }
    return m;
}

inline constexpr const char* z[5] = {
    "11111010001001010110000111001101111101000100101011000011100110",
    "10001110111110010011000010110101000111011111001001100001011010",
    "10101111011100000011010010011000101000010001111110010110110011",
    "11011011101011000110010111100000010010001010011100110100001111",
    "11010001111001101011011000100000010111000011001010010011101111",
};

// the key sizes: 4 words (16-bit), 3 or 4 (24, 32-bit), 2 or 3 (48-bit), 2, 3 or 4 (64-bit)
template <size_t N>
inline void check_key_size(const char* name, size_t sz)
{
    constexpr size_t wb = N / 8;
    constexpr size_t mmin = N == 16 ? 4 : N <= 32 ? 3 : 2;
    constexpr size_t mmax = N == 48 ? 3 : 4;
    if (sz % wb == 0 && sz / wb >= mmin && sz / wb <= mmax) return;
    std::string msg = std::string{ name } + std::to_string(2 * N) + ": wrong key size, ";
    for (size_t m = mmin; m <= mmax; ++m) {
        msg += std::to_string(m * wb);
        msg += m + 2 <= mmax ? ", " : m + 1 == mmax ? " or " : "";
    }
    throw std::invalid_argument(msg + " bytes expected");
}

}

// N: the word size, 16, 24, 32, 48 or 64 (a 32, 48, 64, 96 or 128-bit block)
template <typename DerivedT, size_t N>
class speck_cipher
{
public:
    inline static constexpr std::endian cipher_endianness() noexcept { return std::endian::little; };
    inline static constexpr size_t block_wsize() noexcept { return 2; } // in words
    inline static constexpr size_t word_size = N; // in bits
    using word_type = simon_speck_detail::word_t<N>;

    template <typename QrkT>
    explicit speck_cipher(QrkT const&) {}

    void expand_key(std::span<const unsigned char> key)
    {
        using namespace simon_speck_detail;
        check_key_size<N>("speck", key.size());
        word_type kw[4] = {}; // load_key fills the first m
        const size_t m = load_key<N>(key, kw);
        if constexpr (N == 16) rounds_ = 22;
        else if constexpr (N == 24) rounds_ = m == 3 ? 22 : 23;
        else if constexpr (N == 32) rounds_ = m == 3 ? 26 : 27;
        else if constexpr (N == 48) rounds_ = m == 2 ? 28 : 29;
        else rounds_ = m == 2 ? 32 : m == 3 ? 33 : 34;
        word_type l[3 + 34];
        word_type k = kw[0];
        for (size_t i = 0; i + 1 < m; ++i) l[i] = kw[i + 1];
        for (size_t i = 0; i < rounds_; ++i) {
            rk_[i] = k;
            if (i + 1 == rounds_) break;
            l[i + m - 1] = mask<N>(word_type((k + ror<N>(l[i], alpha)) ^ i));
            k = rol<N>(k, beta) ^ l[i + m - 1];
        }
    }

    void encrypt_block(const word_type* in, word_type* out) const noexcept
    {
        using namespace simon_speck_detail;
        word_type y = in[0], x = in[1];
        for (size_t i = 0; i < rounds_; ++i) {
            x = mask<N>(word_type(ror<N>(x, alpha) + y)) ^ rk_[i];
            y = rol<N>(y, beta) ^ x;
        }
        out[0] = y; out[1] = x;
    }

    void decrypt_block(const word_type* in, word_type* out) const noexcept
    {
        using namespace simon_speck_detail;
        word_type y = in[0], x = in[1];
        for (size_t i = rounds_; i-- > 0;) {
            y = ror<N>(word_type(y ^ x), beta);
            x = rol<N>(mask<N>(word_type((x ^ rk_[i]) - y)), alpha);
        }
        out[0] = y; out[1] = x;
    }

    inline size_t calculate_size() const
    {
        return (sizeof(DerivedT) + sizeof(word_type) - 1) & ~(sizeof(word_type) - 1);
    }

private:
    static constexpr unsigned int alpha = N == 16 ? 7 : 8, beta = N == 16 ? 2 : 3;

    word_type rk_[34];
    size_t rounds_ = 0;
};

template <typename DerivedT, size_t N>
class simon_cipher
{
public:
    inline static constexpr std::endian cipher_endianness() noexcept { return std::endian::little; };
    inline static constexpr size_t block_wsize() noexcept { return 2; } // in words
    inline static constexpr size_t word_size = N; // in bits
    using word_type = simon_speck_detail::word_t<N>;

    template <typename QrkT>
    explicit simon_cipher(QrkT const&) {}

    void expand_key(std::span<const unsigned char> key)
    {
        using namespace simon_speck_detail;
        check_key_size<N>("simon", key.size());
        const size_t m = load_key<N>(key, rk_);
        size_t zi;
        if constexpr (N == 16) {
            rounds_ = 32;
            zi = 0;
        } else if constexpr (N == 24) {
            rounds_ = 36;
            zi = m == 3 ? 0 : 1;
        } else if constexpr (N == 32) {
            rounds_ = m == 3 ? 42 : 44;
            zi = m == 3 ? 2 : 3;
        } else if constexpr (N == 48) {
            rounds_ = m == 2 ? 52 : 54;
            zi = m == 2 ? 2 : 3;
        } else {
            rounds_ = m == 2 ? 68 : m == 3 ? 69 : 72;
            zi = m == 2 ? 2 : m == 3 ? 3 : 4;
        }
        for (size_t i = m; i < rounds_; ++i) {
            word_type t = ror<N>(rk_[i - 1], 3);
            if (m == 4) t ^= rk_[i - 3];
            t ^= ror<N>(t, 1);
            const word_type zbit = z[zi][(i - m) % 62] == '1' ? 1 : 0;
            rk_[i] = mask<N>(word_type(~rk_[i - m])) ^ 3 ^ zbit ^ t;
        }
    }

    void encrypt_block(const word_type* in, word_type* out) const noexcept
    {
        word_type y = in[0], x = in[1];
        for (size_t i = 0; i < rounds_; ++i) {
            const word_type t = x;
            x = y ^ f(x) ^ rk_[i];
            y = t;
        }
        out[0] = y; out[1] = x;
    }

    void decrypt_block(const word_type* in, word_type* out) const noexcept
    {
        word_type y = in[0], x = in[1];
        for (size_t i = rounds_; i-- > 0;) {
            const word_type t = y;
            y = x ^ f(y) ^ rk_[i];
            x = t;
        }
        out[0] = y; out[1] = x;
    }

    inline size_t calculate_size() const
    {
        return (sizeof(DerivedT) + sizeof(word_type) - 1) & ~(sizeof(word_type) - 1);
    }

private:
    static word_type f(word_type x) noexcept
    {
        using namespace simon_speck_detail;
        return (rol<N>(x, 1) & rol<N>(x, 8)) ^ rol<N>(x, 2);
    }

    word_type rk_[72];
    size_t rounds_ = 0;
};

template <size_t N>
struct speck_cipher_type_factory
{
    template <typename DerivedT>
    struct apply { using type = speck_cipher<DerivedT, N>; };
};

template <size_t N>
struct simon_cipher_type_factory
{
    template <typename DerivedT>
    struct apply { using type = simon_cipher<DerivedT, N>; };
};

}
