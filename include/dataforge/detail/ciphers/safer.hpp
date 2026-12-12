/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// SAFER K-64, K-128 (Massey, 1993-1995) and SAFER SK-64, SK-128 (the strengthened key schedule):
// 64-bit block, 8 or 16-byte key, the key schedule and the byte order of Massey's and De Moliner's
// reference code (as Crypto++).
//
//   exp(x) = 45^x mod 257 (256 -> 0), log its inverse
//   round: xor/add the key bytes 0..7, exp/log, add/xor the key bytes 8..15, three layers of the
//   2-PHT (a, b) -> (2a + b, a + b) with a byte permutation; after the last round the output key

#include <bit>
#include <cstdint>
#include <span>
#include <stdexcept>

namespace dataforge {

namespace safer_detail {

struct tables
{
    unsigned char exp[256], log[256];

    tables() noexcept
    {
        unsigned int e = 1;
        for (unsigned int i = 0; i < 256; ++i) {
            exp[i] = static_cast<unsigned char>(e & 0xff); // 45^128 = 256 -> 0
            log[e & 0xff] = static_cast<unsigned char>(i);
            e = (e * 45) % 257;
        }
    }
};

inline tables const& get_tables() noexcept
{
    static const tables t;
    return t;
}

inline unsigned char rol8(unsigned int v, int n) noexcept
{
    return static_cast<unsigned char>(((v << n) | (v >> (8 - n))) & 0xff);
}

}

template <bool StrengthenedV, typename DerivedT>
class safer_cipher
{
public:
    // the block as two big-endian 32-bit words: byte i is the i-th byte of the block
    inline static constexpr std::endian cipher_endianness() noexcept { return std::endian::big; };
    inline static constexpr size_t block_wsize() noexcept { return 2; } // in words
    inline static constexpr size_t word_size = 32; // in bits
    using word_type = uint_least32_t;

    static constexpr unsigned int max_rounds = 13;

    template <typename QrkT>
    explicit safer_cipher(QrkT const& q)
        : rounds_{ q.rounds }
    {
        if (rounds_ > max_rounds) throw std::invalid_argument(StrengthenedV ? "safer_sk: too many rounds, at most 13" : "safer_k: too many rounds, at most 13");
    }

    void expand_key(std::span<const unsigned char> key)
    {
        using namespace safer_detail;
        if (key.size() != 8 && key.size() != 16) {
            throw std::invalid_argument(StrengthenedV ? "safer_sk: wrong key size, 8 or 16 bytes expected" : "safer_k: wrong key size, 8 or 16 bytes expected");
        }
        auto const& t = get_tables();
        if (rounds_ == 0) rounds_ = key.size() == 8 ? (StrengthenedV ? 8 : 6) : 10;
        const unsigned char* k1 = key.data();
        const unsigned char* k2 = key.size() == 8 ? key.data() : key.data() + 8;
        unsigned char ka[9], kb[9];
        ka[8] = kb[8] = 0;
        unsigned char* k = ks_;
        for (int j = 0; j < 8; ++j) {
            ka[8] ^= ka[j] = rol8(k1[j], 5);
            kb[8] ^= kb[j] = *k++ = k2[j];
        }
        for (unsigned int i = 1; i <= rounds_; ++i) {
            for (int j = 0; j < 9; ++j) {
                ka[j] = rol8(ka[j], 6);
                kb[j] = rol8(kb[j], 6);
            }
            for (unsigned int j = 0; j < 8; ++j) {
                const unsigned char a = StrengthenedV ? ka[(j + 2 * i - 1) % 9] : ka[j];
                *k++ = static_cast<unsigned char>((a + t.exp[t.exp[18 * i + j + 1]]) & 0xff);
            }
            for (unsigned int j = 0; j < 8; ++j) {
                const unsigned char b = StrengthenedV ? kb[(j + 2 * i) % 9] : kb[j];
                *k++ = static_cast<unsigned char>((b + t.exp[t.exp[18 * i + j + 10]]) & 0xff);
            }
        }
    }

    void encrypt_block(const word_type* in, word_type* out) const noexcept
    {
        auto const& t = safer_detail::get_tables();
        unsigned char x[8];
        unpack(in, x);
        unsigned char& a = x[0]; unsigned char& b = x[1]; unsigned char& c = x[2]; unsigned char& d = x[3];
        unsigned char& e = x[4]; unsigned char& f = x[5]; unsigned char& g = x[6]; unsigned char& h = x[7];
        const unsigned char* k = ks_;
        for (unsigned int r = 0; r < rounds_; ++r, k += 16) {
            a ^= k[0]; b = add(b, k[1]); c = add(c, k[2]); d ^= k[3];
            e ^= k[4]; f = add(f, k[5]); g = add(g, k[6]); h ^= k[7];
            a = add(t.exp[a], k[8]); b = t.log[b] ^ k[9]; c = t.log[c] ^ k[10]; d = add(t.exp[d], k[11]);
            e = add(t.exp[e], k[12]); f = t.log[f] ^ k[13]; g = t.log[g] ^ k[14]; h = add(t.exp[h], k[15]);
            pht(a, b); pht(c, d); pht(e, f); pht(g, h);
            pht(a, c); pht(e, g); pht(b, d); pht(f, h);
            pht(a, e); pht(b, f); pht(c, g); pht(d, h);
            unsigned char tmp = b; b = e; e = c; c = tmp;
            tmp = d; d = f; f = g; g = tmp;
        }
        a ^= k[0]; b = add(b, k[1]); c = add(c, k[2]); d ^= k[3];
        e ^= k[4]; f = add(f, k[5]); g = add(g, k[6]); h ^= k[7];
        pack(x, out);
    }

    void decrypt_block(const word_type* in, word_type* out) const noexcept
    {
        auto const& t = safer_detail::get_tables();
        unsigned char x[8];
        unpack(in, x);
        unsigned char& a = x[0]; unsigned char& b = x[1]; unsigned char& c = x[2]; unsigned char& d = x[3];
        unsigned char& e = x[4]; unsigned char& f = x[5]; unsigned char& g = x[6]; unsigned char& h = x[7];
        const unsigned char* k = ks_ + 16 * rounds_;
        h ^= k[7]; g = sub(g, k[6]); f = sub(f, k[5]); e ^= k[4];
        d ^= k[3]; c = sub(c, k[2]); b = sub(b, k[1]); a ^= k[0];
        for (unsigned int r = 0; r < rounds_; ++r) {
            k -= 16;
            unsigned char tmp = e; e = b; b = c; c = tmp;
            tmp = f; f = d; d = g; g = tmp;
            ipht(a, e); ipht(b, f); ipht(c, g); ipht(d, h);
            ipht(a, c); ipht(e, g); ipht(b, d); ipht(f, h);
            ipht(a, b); ipht(c, d); ipht(e, f); ipht(g, h);
            h = sub(h, k[15]); g ^= k[14]; f ^= k[13]; e = sub(e, k[12]);
            d = sub(d, k[11]); c ^= k[10]; b ^= k[9]; a = sub(a, k[8]);
            h = t.log[h] ^ k[7]; g = sub(t.exp[g], k[6]); f = sub(t.exp[f], k[5]); e = t.log[e] ^ k[4];
            d = t.log[d] ^ k[3]; c = sub(t.exp[c], k[2]); b = sub(t.exp[b], k[1]); a = t.log[a] ^ k[0];
        }
        pack(x, out);
    }

    inline size_t calculate_size() const
    {
        return (sizeof(DerivedT) + sizeof(word_type) - 1) & ~(sizeof(word_type) - 1);
    }

private:
    static unsigned char add(unsigned int a, unsigned int b) noexcept { return static_cast<unsigned char>((a + b) & 0xff); }
    static unsigned char sub(unsigned int a, unsigned int b) noexcept { return static_cast<unsigned char>((a - b) & 0xff); }
    static void pht(unsigned char& x, unsigned char& y) noexcept { y = add(y, x); x = add(x, y); }
    static void ipht(unsigned char& x, unsigned char& y) noexcept { x = sub(x, y); y = sub(y, x); }

    static void unpack(const word_type* in, unsigned char* x) noexcept
    {
        for (int i = 0; i < 8; ++i) x[i] = static_cast<unsigned char>(in[i / 4] >> (24 - 8 * (i % 4)));
    }

    static void pack(const unsigned char* x, word_type* out) noexcept
    {
        for (int w = 0; w < 2; ++w) {
            out[w] = (uint_least32_t(x[4 * w]) << 24) | (uint_least32_t(x[4 * w + 1]) << 16) | (uint_least32_t(x[4 * w + 2]) << 8) | uint_least32_t(x[4 * w + 3]);
        }
    }

    unsigned int rounds_;
    unsigned char ks_[8 * (1 + 2 * max_rounds)];
};

template <bool StrengthenedV>
struct safer_cipher_type_factory
{
    template <typename DerivedT>
    struct apply { using type = safer_cipher<StrengthenedV, DerivedT>; };
};

}
