/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// Threefish (the tweakable block cipher of Skein 1.3): Nw = 4, 8 or 16 little-endian 64-bit words
// (a 256, 512 or 1024-bit block and key), a 128-bit tweak. 72 rounds (80 for Threefish-1024) of
// MIX (a += b, b = b <<< R ^ a) on the word pairs of the reference implementation; a subkey every
// 4 rounds from the key words, their parity word (C240 ^ ...), the tweak and the subkey number.

#include <bit>
#include <cstdint>
#include <span>
#include <stdexcept>

namespace dataforge {

namespace threefish_detail {

inline std::uint64_t rol(std::uint64_t v, unsigned int n) noexcept { return (v << n) | (v >> (64 - n)); }
inline std::uint64_t ror(std::uint64_t v, unsigned int n) noexcept { return (v >> n) | (v << (64 - n)); }

template <size_t Nw> struct params;

template <> struct params<4>
{
    static constexpr unsigned int rounds = 72;
    static constexpr unsigned char rot[8][2] = { { 14, 16 }, { 52, 57 }, { 23, 40 }, { 5, 37 }, { 25, 33 }, { 46, 12 }, { 58, 22 }, { 32, 32 } };
    // the word pairs of the 4 rounds of a subkey period: (idx[2j], idx[2j+1])
    static constexpr unsigned char idx[4][4] = { { 0, 1, 2, 3 }, { 0, 3, 2, 1 }, { 0, 1, 2, 3 }, { 0, 3, 2, 1 } };
};

template <> struct params<8>
{
    static constexpr unsigned int rounds = 72;
    static constexpr unsigned char rot[8][4] = {
        { 46, 36, 19, 37 }, { 33, 27, 14, 42 }, { 17, 49, 36, 39 }, { 44, 9, 54, 56 },
        { 39, 30, 34, 24 }, { 13, 50, 10, 17 }, { 25, 29, 39, 43 }, { 8, 35, 56, 22 }
    };
    static constexpr unsigned char idx[4][8] = {
        { 0, 1, 2, 3, 4, 5, 6, 7 }, { 2, 1, 4, 7, 6, 5, 0, 3 }, { 4, 1, 6, 3, 0, 5, 2, 7 }, { 6, 1, 0, 7, 2, 5, 4, 3 }
    };
};

template <> struct params<16>
{
    static constexpr unsigned int rounds = 80;
    static constexpr unsigned char rot[8][8] = {
        { 24, 13, 8, 47, 8, 17, 22, 37 }, { 38, 19, 10, 55, 49, 18, 23, 52 },
        { 33, 4, 51, 13, 34, 41, 59, 17 }, { 5, 20, 48, 41, 47, 28, 16, 25 },
        { 41, 9, 37, 31, 12, 47, 44, 30 }, { 16, 34, 56, 51, 4, 53, 42, 41 },
        { 31, 44, 47, 46, 19, 42, 44, 25 }, { 9, 48, 35, 52, 23, 31, 37, 20 }
    };
    static constexpr unsigned char idx[4][16] = {
        { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 },
        { 0, 9, 2, 13, 6, 11, 4, 15, 10, 7, 12, 3, 14, 5, 8, 1 },
        { 0, 7, 2, 5, 4, 3, 6, 1, 12, 15, 14, 13, 8, 11, 10, 9 },
        { 0, 15, 2, 11, 6, 13, 4, 9, 14, 1, 8, 5, 10, 3, 12, 7 }
    };
};

// the key words with their parity word and the tweak words with theirs
template <size_t Nw>
struct schedule
{
    std::uint64_t key[Nw + 1];
    std::uint64_t tw[3];

    void set_key(const std::uint64_t* k) noexcept
    {
        key[Nw] = 0x1bd11bdaa9fc1a22ull;
        for (size_t i = 0; i < Nw; ++i) {
            key[i] = k[i];
            key[Nw] ^= k[i];
        }
    }

    void set_tweak(const std::uint64_t* t) noexcept
    {
        tw[0] = t[0];
        tw[1] = t[1];
        tw[2] = t[0] ^ t[1];
    }

    void add_subkey(std::uint64_t* x, unsigned int s) const noexcept
    {
        for (size_t i = 0; i < Nw; ++i) x[i] += key[(s + i) % (Nw + 1)];
        x[Nw - 3] += tw[s % 3];
        x[Nw - 2] += tw[(s + 1) % 3];
        x[Nw - 1] += s;
    }

    void sub_subkey(std::uint64_t* x, unsigned int s) const noexcept
    {
        for (size_t i = 0; i < Nw; ++i) x[i] -= key[(s + i) % (Nw + 1)];
        x[Nw - 3] -= tw[s % 3];
        x[Nw - 2] -= tw[(s + 1) % 3];
        x[Nw - 1] -= s;
    }

    void encrypt(const std::uint64_t* p, std::uint64_t* out) const noexcept
    {
        using par = params<Nw>;
        std::uint64_t x[Nw];
        for (size_t i = 0; i < Nw; ++i) x[i] = p[i];
        add_subkey(x, 0);
        for (unsigned int d = 0; d < par::rounds; ++d) {
            const unsigned char* ix = par::idx[d % 4];
            const unsigned char* r = par::rot[d % 8];
            for (size_t j = 0; j < Nw / 2; ++j) {
                std::uint64_t& a = x[ix[2 * j]];
                std::uint64_t& b = x[ix[2 * j + 1]];
                a += b;
                b = rol(b, r[j]) ^ a;
            }
            if (d % 4 == 3) add_subkey(x, d / 4 + 1);
        }
        for (size_t i = 0; i < Nw; ++i) out[i] = x[i];
    }

    void decrypt(const std::uint64_t* c, std::uint64_t* out) const noexcept
    {
        using par = params<Nw>;
        std::uint64_t x[Nw];
        for (size_t i = 0; i < Nw; ++i) x[i] = c[i];
        for (unsigned int d = par::rounds; d-- > 0;) {
            if (d % 4 == 3) sub_subkey(x, d / 4 + 1);
            const unsigned char* ix = par::idx[d % 4];
            const unsigned char* r = par::rot[d % 8];
            for (size_t j = 0; j < Nw / 2; ++j) {
                std::uint64_t& a = x[ix[2 * j]];
                std::uint64_t& b = x[ix[2 * j + 1]];
                b = ror(b ^ a, r[j]);
                a -= b;
            }
        }
        sub_subkey(x, 0);
        for (size_t i = 0; i < Nw; ++i) out[i] = x[i];
    }
};

}

template <size_t Nw, typename DerivedT>
class threefish_cipher
{
public:
    inline static constexpr std::endian cipher_endianness() noexcept { return std::endian::little; };
    inline static constexpr size_t block_wsize() noexcept { return Nw; } // in words
    inline static constexpr size_t word_size = 64; // in bits
    using word_type = uint_least64_t;

    // the tweak is copied here: the quark may be gone when the blocks come
    template <typename QrkT>
    explicit threefish_cipher(QrkT const& q)
    {
        if (!q.tweak.empty() && q.tweak.size() != 16) throw std::invalid_argument("threefish: wrong tweak size, 16 bytes expected");
        std::uint64_t t[2] = {};
        for (size_t i = 0; i < q.tweak.size(); ++i) t[i / 8] |= std::uint64_t(q.tweak[i]) << (8 * (i % 8));
        s_.set_tweak(t);
    }

    void expand_key(std::span<const unsigned char> key)
    {
        if (key.size() != 8 * Nw) {
            throw std::invalid_argument(Nw == 4 ? "threefish: wrong key size, 32 bytes expected"
                : (Nw == 8 ? "threefish: wrong key size, 64 bytes expected" : "threefish: wrong key size, 128 bytes expected"));
        }
        std::uint64_t k[Nw] = {};
        for (size_t i = 0; i < key.size(); ++i) k[i / 8] |= std::uint64_t(key[i]) << (8 * (i % 8));
        s_.set_key(k);
    }

    void encrypt_block(const word_type* in, word_type* out) const noexcept
    {
        std::uint64_t x[Nw];
        for (size_t i = 0; i < Nw; ++i) x[i] = in[i];
        s_.encrypt(x, x);
        for (size_t i = 0; i < Nw; ++i) out[i] = x[i];
    }

    void decrypt_block(const word_type* in, word_type* out) const noexcept
    {
        std::uint64_t x[Nw];
        for (size_t i = 0; i < Nw; ++i) x[i] = in[i];
        s_.decrypt(x, x);
        for (size_t i = 0; i < Nw; ++i) out[i] = x[i];
    }

    inline size_t calculate_size() const
    {
        return (sizeof(DerivedT) + sizeof(word_type) - 1) & ~(sizeof(word_type) - 1);
    }

private:
    threefish_detail::schedule<Nw> s_;
};

template <size_t Nw>
struct threefish_cipher_type_factory
{
    template <typename DerivedT>
    struct apply { using type = threefish_cipher<Nw, DerivedT>; };
};

}
