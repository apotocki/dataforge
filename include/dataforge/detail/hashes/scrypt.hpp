/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

#include <cstdint>
#include <cstring>
#include <limits>
#include <stdexcept>
#include <vector>

#include "kdf.hpp" // secure_zero
#include "../ciphers/salsa20.hpp"

namespace dataforge::scrypt_detail {

// RFC 7914 section 6: N > 1 a power of 2, N < 2^(128 r / 8), p <= ((2^32 - 1) * 32) / (128 r);
// the memory (128 r N bytes) must be addressable
inline void check(uint_least64_t n, uint_least32_t r, uint_least32_t p, size_t size)
{
    if (n < 2 || (n & (n - 1))) throw std::invalid_argument("scrypt: N must be a power of 2 greater than 1");
    if (!r || !p) throw std::invalid_argument("scrypt: r and p must be positive");
    if (!size) throw std::invalid_argument("scrypt: the key size must be positive");
    if (r < 4 && n >= (uint_least64_t{ 1 } << (16 * r))) throw std::invalid_argument("scrypt: N must be less than 2^(16 r)");
    if (static_cast<uint_least64_t>(p) * r > 0x3fffffffull) throw std::invalid_argument("scrypt: p * r must be less than 2^30");
    if (size / 32 >= 0xffffffffull) throw std::invalid_argument("scrypt: the key is too long");
    constexpr uint_least64_t smax = (std::numeric_limits<size_t>::max)();
    if (n > smax / (128ull * r) || static_cast<uint_least64_t>(p) * 128 * r > smax)
        throw std::invalid_argument("scrypt: the parameters are too large for the address space");
}

inline void xor_words(uint_least32_t* d, const uint_least32_t* s, size_t n) noexcept
{
    for (size_t i = 0; i < n; ++i) d[i] ^= s[i];
}

// scryptBlockMix (RFC 7914 section 4) of B (2r 64-byte blocks) into Y: Y_i = Salsa20/8(Y_{i-1} ^ B_i),
// the even-indexed Y first, then the odd-indexed
inline void block_mix(const uint_least32_t* b, uint_least32_t* y, size_t r) noexcept
{
    uint_least32_t x[16], t[16];
    std::memcpy(x, b + (2 * r - 1) * 16, sizeof x);
    for (size_t i = 0; i < 2 * r; ++i) {
        xor_words(x, b + i * 16, 16);
        std::memcpy(t, x, sizeof t);
        salsa20_detail::rounds(t, 8);
        for (int k = 0; k < 16; ++k) x[k] = (x[k] + t[k]) & 0xffffffff;
        std::memcpy(y + ((i & 1) ? r + i / 2 : i / 2) * 16, x, sizeof x);
    }
    kdf_detail::secure_zero(x, sizeof x);
    kdf_detail::secure_zero(t, sizeof t);
}

// scryptROMix (RFC 7914 section 5) of one 128 r-byte block in place; v holds 32 r N words, xy 64 r; a progress step
// per BlockMix (2 N) if ReportV (without a callback the loops are those of before)
template <bool ReportV>
void ro_mix(unsigned char* block, size_t r, uint_least64_t n, uint_least32_t* v, uint_least32_t* xy, progress_detail::reporter& pr) noexcept(!ReportV)
{
    const size_t words = 32 * r;
    uint_least32_t* x = xy;
    uint_least32_t* y = xy + words;
    for (size_t i = 0; i < words; ++i) x[i] = salsa20_detail::load_le32(block + 4 * i);

    for (uint_least64_t i = 0; i < n; ++i) {
        std::memcpy(v + i * words, x, words * 4);
        block_mix(x, y, r);
        std::swap(x, y);
        if constexpr (ReportV) pr.advance();
    }
    for (uint_least64_t i = 0; i < n; ++i) {
        // Integerify: the last 64-byte block as a little-endian integer, modulo N
        const uint_least32_t* last = x + (2 * r - 1) * 16;
        const uint_least64_t j = ((static_cast<uint_least64_t>(last[1]) << 32) | last[0]) & (n - 1);
        xor_words(x, v + j * words, words);
        block_mix(x, y, r);
        std::swap(x, y);
        if constexpr (ReportV) pr.advance();
    }
    for (size_t i = 0; i < words; ++i) salsa20_detail::store_le32(block + 4 * i, x[i]);
}

// the memory-hard part: B = p blocks of 128 r bytes, each mixed by ROMix; progress: a step per BlockMix, total 2 N p
inline void mix(std::vector<unsigned char>& b, uint_least64_t n, uint_least32_t r, uint_least32_t p, progress_callback const& progress = {})
{
    const size_t words = 32 * static_cast<size_t>(r);
    std::vector<uint_least32_t> v(static_cast<size_t>(n) * words);
    std::vector<uint_least32_t> xy(2 * words);
    auto wipe = [&] {
        kdf_detail::secure_zero(v.data(), v.size() * sizeof(uint_least32_t));
        kdf_detail::secure_zero(xy.data(), xy.size() * sizeof(uint_least32_t));
    };
    progress_detail::reporter pr{ progress, 2 * n * p };
    try {
        for (uint_least32_t i = 0; i < p; ++i) {
            if (pr.active()) ro_mix<true>(b.data() + i * 4 * words, r, n, v.data(), xy.data(), pr);
            else ro_mix<false>(b.data() + i * 4 * words, r, n, v.data(), xy.data(), pr);
        }
    } catch (...) {
        wipe();
        throw;
    }
    wipe();
}

}
