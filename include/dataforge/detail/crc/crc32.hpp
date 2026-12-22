/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// The 32-bit CRCs by "slicing-by-8" (Kounavis, Berry: "Novel Table Lookup-Based Algorithms for High-Performance
// CRC Generation"): eight bytes a step through eight tables, built at compile time.

#include <cstddef>
#include <cstdint>
#include <span>

namespace dataforge::crc_detail {

// t[0] is the table of the bytewise algorithm; t[k][b] - the CRC of the byte b followed by k zero bytes.
// Reflected: the register is kept bit-reversed (the first bit of the data is the lowest one), as in ZIP.
struct crc32_tables
{
    uint32_t t[8][256];

    constexpr crc32_tables(uint32_t polynomial, bool reflected) noexcept : t{}
    {
        uint32_t reversed = 0;
        for (int i = 0; i < 32; ++i) reversed |= ((polynomial >> i) & 1u) << (31 - i);

        for (uint32_t i = 0; i < 256; ++i) {
            uint32_t c = reflected ? i : i << 24;
            for (int bit = 0; bit < 8; ++bit) {
                if (reflected) c = (c & 1u) ? (c >> 1) ^ reversed : c >> 1;
                else c = (c & 0x80000000u) ? (c << 1) ^ polynomial : c << 1;
            }
            t[0][i] = c;
        }
        for (int k = 1; k < 8; ++k) {
            for (uint32_t i = 0; i < 256; ++i) {
                const uint32_t c = t[k - 1][i];
                t[k][i] = reflected ? (c >> 8) ^ t[0][c & 0xffu] : (c << 8) ^ t[0][c >> 24];
            }
        }
    }
};

template <uint32_t PolynomialV, bool ReflectedV>
inline constexpr crc32_tables crc32_tables_v{ PolynomialV, ReflectedV };

// Takes the data into the register `crc` (no initial value or final xor here). The bytes are loaded by shifts:
// any alignment and byte order.
template <bool ReflectedV>
inline uint32_t crc32_slice8(crc32_tables const& tables, uint32_t crc, const unsigned char* p, size_t len) noexcept
{
    auto const& t = tables.t;
    for (; len >= 8; p += 8, len -= 8) {
        if constexpr (ReflectedV) {
            crc ^= uint32_t{ p[0] } | uint32_t{ p[1] } << 8 | uint32_t{ p[2] } << 16 | uint32_t{ p[3] } << 24;
            crc = t[7][crc & 0xffu] ^ t[6][(crc >> 8) & 0xffu] ^ t[5][(crc >> 16) & 0xffu] ^ t[4][crc >> 24]
                ^ t[3][p[4]] ^ t[2][p[5]] ^ t[1][p[6]] ^ t[0][p[7]];
        } else {
            crc ^= uint32_t{ p[0] } << 24 | uint32_t{ p[1] } << 16 | uint32_t{ p[2] } << 8 | uint32_t{ p[3] };
            crc = t[7][crc >> 24] ^ t[6][(crc >> 16) & 0xffu] ^ t[5][(crc >> 8) & 0xffu] ^ t[4][crc & 0xffu]
                ^ t[3][p[4]] ^ t[2][p[5]] ^ t[1][p[6]] ^ t[0][p[7]];
        }
    }
    for (; len; ++p, --len) {
        if constexpr (ReflectedV) crc = (crc >> 8) ^ t[0][(crc ^ *p) & 0xffu];
        else crc = (crc << 8) ^ t[0][(crc >> 24) ^ *p];
    }
    return crc;
}

}

namespace dataforge {

// The CRC-32 of ZIP, gzip, PNG and zlib (crc32_type::DEFAULT) of data that come in parts, without an iterator:
// `crc` is the CRC of the data before these (0 - none), the result - that of all of them, as zlib's crc32().
[[nodiscard]] inline uint32_t crc32_update(uint32_t crc, std::span<const unsigned char> data) noexcept
{
    return ~crc_detail::crc32_slice8<true>(crc_detail::crc32_tables_v<0x04C11DB7, true>, ~crc, data.data(), data.size());
}

}
