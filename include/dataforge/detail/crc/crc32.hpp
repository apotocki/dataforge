/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// The 32-bit CRCs. Portable: "slicing-by-8" (Kounavis, Berry: "Novel Table Lookup-Based Algorithms for High-Performance
// CRC Generation"), eight bytes a step through eight tables. Hardware (DATAFORGE_ACCEL_PROFILE, ../config.hpp):
// folding by carry-less multiplication (Gopal et al., Intel: "Fast CRC Computation for Generic Polynomials Using
// PCLMULQDQ Instruction") with PCLMULQDQ on x86 and PMULL on AArch64 for every polynomial, and AArch64's CRC32
// instructions for the two they know. The tables and the folding constants are computed at compile time.

#include <cstddef>
#include <cstdint>
#include <span>

#include "../config.hpp"

#if DATAFORGE_TARGET_X86 && DATAFORGE_ACCEL_IMPL != DATAFORGE_ACCEL_NONE
#   define DATAFORGE_ACCEL_CAN_COMPILE_X86_PCLMUL 1
#else
#   define DATAFORGE_ACCEL_CAN_COMPILE_X86_PCLMUL 0
#endif

// GCC and Clang (16 on: the target attribute in GCC's form); MSVC's ARM64 compiler takes the portable code.
// DATAFORGE_PROFILE_ARM_NEON is for any AArch64: neither PMULL nor CRC32 is in every one.
#if DATAFORGE_TARGET_ARM64 && defined(__GNUC__) && (!defined(__clang__) || __clang_major__ >= 16) \
    && defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__ \
    && (DATAFORGE_ACCEL_IMPL == DATAFORGE_ACCEL_AUTODETECT_MODE || DATAFORGE_ACCEL_ARM_USE_CRYPTO)
#   define DATAFORGE_ACCEL_CAN_COMPILE_ARM_CRC32 1
#else
#   define DATAFORGE_ACCEL_CAN_COMPILE_ARM_CRC32 0
#endif

namespace dataforge::crc_detail {

constexpr uint32_t crc32_reversed(uint32_t v) noexcept
{
    uint32_t r = 0;
    for (int i = 0; i < 32; ++i) r |= ((v >> i) & 1u) << (31 - i);
    return r;
}

// What a polynomial needs. Reflected: the register is kept bit-reversed (the first bit of the data is the lowest
// one), as in ZIP.
struct crc32_constants
{
    // t[0] is the table of the bytewise algorithm; t[k][b] - the CRC of the byte b followed by k zero bytes
    uint32_t t[8][256];

    // the multipliers of the low and the high half of 16 bytes that carry them over 64 / 16 bytes of the data
    alignas(16) uint64_t fold64[2];
    alignas(16) uint64_t fold16[2];

    bool zip, castagnoli; // the reflected polynomials of AArch64's instructions

    constexpr crc32_constants(uint32_t polynomial, bool reflected) noexcept
        : t{}, fold64{}, fold16{}
        , zip{ reflected && polynomial == 0x04C11DB7 }, castagnoli{ reflected && polynomial == 0x1EDC6F41 }
    {
        const uint32_t reversed = crc32_reversed(polynomial);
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

        set_fold(fold64, polynomial, reflected, 512);
        set_fold(fold16, polynomial, reflected, 128);
    }

private:
    // x^n modulo the polynomial
    static constexpr uint32_t x_power(uint32_t polynomial, int n) noexcept
    {
        uint32_t r = 1;
        for (; n; --n) r = (r & 0x80000000u) ? (r << 1) ^ polynomial : r << 1;
        return r;
    }

    // Not reflected, the high half is the first in the data. Reflected - the low one, and the product of two reversed
    // numbers is one bit short of the reversed product: hence the shift by one, and the powers less by 32.
    static constexpr void set_fold(uint64_t(&f)[2], uint32_t polynomial, bool reflected, int bits) noexcept
    {
        if (reflected) {
            f[0] = uint64_t{ crc32_reversed(x_power(polynomial, bits + 32)) } << 1;
            f[1] = uint64_t{ crc32_reversed(x_power(polynomial, bits - 32)) } << 1;
        } else {
            f[0] = x_power(polynomial, bits);
            f[1] = x_power(polynomial, bits + 64);
        }
    }
};

template <uint32_t PolynomialV, bool ReflectedV>
inline constexpr crc32_constants crc32_constants_v{ PolynomialV, ReflectedV };

// These functions take the data into the register `crc`: no initial value or final xor here.

// The bytes are loaded by shifts: any alignment and byte order.
template <bool ReflectedV>
inline uint32_t crc32_slice8(crc32_constants const& constants, uint32_t crc, const unsigned char* p, size_t len) noexcept
{
    auto const& t = constants.t;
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

#if DATAFORGE_ACCEL_CAN_COMPILE_X86_PCLMUL
#   include "crc32_pclmul_x86.ipp"
#elif DATAFORGE_ACCEL_CAN_COMPILE_ARM_CRC32
#   include "crc32_arm.ipp"
#endif

namespace dataforge::crc_detail {

// By the best means there are
template <bool ReflectedV>
inline uint32_t crc32_input(crc32_constants const& constants, uint32_t crc, const unsigned char* p, size_t len) noexcept
{
#if DATAFORGE_ACCEL_CAN_COMPILE_X86_PCLMUL || DATAFORGE_ACCEL_CAN_COMPILE_ARM_CRC32
    if (len >= 64 && crc32_has_clmul()) {
        const size_t folded = len & ~size_t{ 15 };
        crc = crc32_fold<ReflectedV>(constants, crc, p, folded);
        p += folded;
        len -= folded;
    }
#endif
#if DATAFORGE_ACCEL_CAN_COMPILE_ARM_CRC32
    if constexpr (ReflectedV) {
        if (len >= 8 && (constants.zip || constants.castagnoli) && crc32_has_instructions()) {
            return constants.zip ? crc32_instructions<false>(crc, p, len) : crc32_instructions<true>(crc, p, len);
        }
    }
#endif
    return crc32_slice8<ReflectedV>(constants, crc, p, len);
}

}

namespace dataforge {

// The CRC-32 of ZIP, gzip, PNG and zlib (crc32_type::DEFAULT) of data that come in parts, without an iterator:
// `crc` is the CRC of the data before these (0 - none), the result - that of all of them, as zlib's crc32().
[[nodiscard]] inline uint32_t crc32_update(uint32_t crc, std::span<const unsigned char> data) noexcept
{
    return ~crc_detail::crc32_input<true>(crc_detail::crc32_constants_v<0x04C11DB7, true>, ~crc, data.data(), data.size());
}

}
