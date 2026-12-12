/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// SHACAL-2 (Handschuh, Naccache; NESSIE, 2000): the SHA-256 compression function without the
// feed-forward as a block cipher. 256-bit block (the state A..H, big-endian words), a key of 16 to
// 64 bytes in steps of 4, zero-padded to 64 bytes: the message words W0..W15, expanded to W0..W63
// by the SHA-256 schedule.

#include <bit>
#include <cstdint>
#include <span>
#include <stdexcept>

#include "../hashes/sha2.hpp"

namespace dataforge {

template <typename DerivedT>
class shacal2_cipher
{
public:
    inline static constexpr std::endian cipher_endianness() noexcept { return std::endian::big; };
    inline static constexpr size_t block_wsize() noexcept { return 8; } // in words
    inline static constexpr size_t word_size = 32; // in bits
    using word_type = uint_least32_t;

    template <typename QrkT>
    explicit shacal2_cipher(QrkT const&) {}

    void expand_key(std::span<const unsigned char> key)
    {
        if (key.size() < 16 || key.size() > 64 || key.size() % 4) {
            throw std::invalid_argument("shacal2: wrong key size, 16 to 64 bytes in steps of 4 expected");
        }
        auto const* K = sha2_detail::sha2_def_base<256>::K;
        std::uint32_t w[64] = {};
        for (size_t i = 0; i < key.size(); ++i) w[i / 4] |= std::uint32_t(key[i]) << (24 - 8 * (i % 4));
        for (int t = 16; t < 64; ++t) {
            const std::uint32_t s0 = ror(w[t - 15], 7) ^ ror(w[t - 15], 18) ^ (w[t - 15] >> 3);
            const std::uint32_t s1 = ror(w[t - 2], 17) ^ ror(w[t - 2], 19) ^ (w[t - 2] >> 10);
            w[t] = w[t - 16] + s0 + w[t - 7] + s1;
        }
        for (int t = 0; t < 64; ++t) rk_[t] = static_cast<std::uint32_t>(K[t]) + w[t];
    }

    void encrypt_block(const word_type* in, word_type* out) const noexcept
    {
        std::uint32_t a = std::uint32_t(in[0]), b = std::uint32_t(in[1]), c = std::uint32_t(in[2]), d = std::uint32_t(in[3]);
        std::uint32_t e = std::uint32_t(in[4]), f = std::uint32_t(in[5]), g = std::uint32_t(in[6]), h = std::uint32_t(in[7]);
        for (int t = 0; t < 64; ++t) {
            const std::uint32_t t1 = h + sigma1(e) + ch(e, f, g) + rk_[t];
            const std::uint32_t t2 = sigma0(a) + maj(a, b, c);
            h = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        out[0] = a; out[1] = b; out[2] = c; out[3] = d;
        out[4] = e; out[5] = f; out[6] = g; out[7] = h;
    }

    void decrypt_block(const word_type* in, word_type* out) const noexcept
    {
        std::uint32_t a = std::uint32_t(in[0]), b = std::uint32_t(in[1]), c = std::uint32_t(in[2]), d = std::uint32_t(in[3]);
        std::uint32_t e = std::uint32_t(in[4]), f = std::uint32_t(in[5]), g = std::uint32_t(in[6]), h = std::uint32_t(in[7]);
        for (int t = 63; t >= 0; --t) {
            // (a, ..., h) is the state after round t: recover the state before it
            const std::uint32_t pa = b, pb = c, pc = d, pe = f, pf = g, pg = h;
            const std::uint32_t t2 = sigma0(pa) + maj(pa, pb, pc);
            const std::uint32_t t1 = a - t2;
            const std::uint32_t pd = e - t1;
            const std::uint32_t ph = t1 - sigma1(pe) - ch(pe, pf, pg) - rk_[t];
            a = pa; b = pb; c = pc; d = pd; e = pe; f = pf; g = pg; h = ph;
        }
        out[0] = a; out[1] = b; out[2] = c; out[3] = d;
        out[4] = e; out[5] = f; out[6] = g; out[7] = h;
    }

    inline size_t calculate_size() const
    {
        return (sizeof(DerivedT) + sizeof(word_type) - 1) & ~(sizeof(word_type) - 1);
    }

private:
    static std::uint32_t ror(std::uint32_t v, int n) noexcept { return (v >> n) | (v << (32 - n)); }
    static std::uint32_t sigma0(std::uint32_t x) noexcept { return ror(x, 2) ^ ror(x, 13) ^ ror(x, 22); }
    static std::uint32_t sigma1(std::uint32_t x) noexcept { return ror(x, 6) ^ ror(x, 11) ^ ror(x, 25); }
    static std::uint32_t ch(std::uint32_t x, std::uint32_t y, std::uint32_t z) noexcept { return (x & y) ^ (~x & z); }
    static std::uint32_t maj(std::uint32_t x, std::uint32_t y, std::uint32_t z) noexcept { return (x & y) ^ (x & z) ^ (y & z); }

    std::uint32_t rk_[64];
};

struct shacal2_cipher_type_factory
{
    template <typename DerivedT>
    struct apply { using type = shacal2_cipher<DerivedT>; };
};

}
