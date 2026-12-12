/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// Fixed-width unsigned integers in limbs (the least significant limb first) for the elliptic
// curve arithmetic. The limb type is a template parameter: 64-bit limbs where the compiler has
// a 64x64->128 multiplication (unsigned __int128 on GCC/Clang, _umul128 / __umulh on MSVC), 32-bit
// limbs otherwise (default_limb_t); both work everywhere (the 64-bit multiplication has a
// portable fallback). Not constant-time: the aim is correctness, not side-channel resistance.

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <type_traits>

#if defined(_MSC_VER) && !defined(__clang__) && (defined(_M_X64) || defined(_M_ARM64))
#   include <intrin.h>
#endif

namespace dataforge::ecc_detail {

#if defined(__SIZEOF_INT128__)
#   define DATAFORGE_ECC_WIDE_MUL64 1
__extension__ typedef unsigned __int128 uint128_t;
#elif defined(_MSC_VER) && !defined(__clang__) && (defined(_M_X64) || defined(_M_ARM64))
#   define DATAFORGE_ECC_WIDE_MUL64 1
#else
#   define DATAFORGE_ECC_WIDE_MUL64 0
#endif

using default_limb_t = std::conditional_t<DATAFORGE_ECC_WIDE_MUL64 != 0, std::uint64_t, std::uint32_t>;

// lo of a * b; hi of it to hi
inline std::uint32_t mul_wide(std::uint32_t a, std::uint32_t b, std::uint32_t& hi) noexcept
{
    const std::uint64_t r = std::uint64_t(a) * b;
    hi = static_cast<std::uint32_t>(r >> 32);
    return static_cast<std::uint32_t>(r);
}

inline std::uint64_t mul_wide(std::uint64_t a, std::uint64_t b, std::uint64_t& hi) noexcept
{
#if defined(__SIZEOF_INT128__)
    const uint128_t r = uint128_t(a) * b;
    hi = static_cast<std::uint64_t>(r >> 64);
    return static_cast<std::uint64_t>(r);
#elif defined(_MSC_VER) && !defined(__clang__) && defined(_M_X64)
    return _umul128(a, b, &hi);
#elif defined(_MSC_VER) && !defined(__clang__) && defined(_M_ARM64)
    hi = __umulh(a, b);
    return a * b;
#else
    const std::uint64_t a0 = a & 0xffffffffu, a1 = a >> 32, b0 = b & 0xffffffffu, b1 = b >> 32;
    const std::uint64_t p00 = a0 * b0, p01 = a0 * b1, p10 = a1 * b0, p11 = a1 * b1;
    const std::uint64_t mid = (p00 >> 32) + (p01 & 0xffffffffu) + (p10 & 0xffffffffu);
    hi = p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32);
    return (mid << 32) | (p00 & 0xffffffffu);
#endif
}

// a + b + carry; the carry out to carry (0 or 1)
template <typename LimbT>
inline LimbT addc(LimbT a, LimbT b, LimbT& carry) noexcept
{
    LimbT s = a + carry;
    LimbT c = s < carry;
    s += b;
    c += s < b;
    carry = c;
    return s;
}

// a - b - borrow; the borrow out to borrow (0 or 1)
template <typename LimbT>
inline LimbT subb(LimbT a, LimbT b, LimbT& borrow) noexcept
{
    const LimbT d = a - b;
    LimbT w = a < b;
    const LimbT r = d - borrow;
    w += d < borrow;
    borrow = w;
    return r;
}

// lo of a * b + c + carry; hi to carry (no overflow: (2^w - 1)^2 + 2 (2^w - 1) < 2^2w)
template <typename LimbT>
inline LimbT mul_add(LimbT a, LimbT b, LimbT c, LimbT& carry) noexcept
{
    LimbT hi;
    LimbT lo = mul_wide(a, b, hi);
    lo += c;
    hi += lo < c;
    lo += carry;
    hi += lo < carry;
    carry = hi;
    return lo;
}

// an unsigned integer of N limbs
template <typename LimbT, size_t N>
struct uintn
{
    static_assert(std::is_same_v<LimbT, std::uint32_t> || std::is_same_v<LimbT, std::uint64_t>);
    using limb_type = LimbT;
    static constexpr size_t limb_count = N;
    static constexpr size_t limb_bits = 8 * sizeof(LimbT);
    static constexpr size_t byte_size = N * sizeof(LimbT);

    LimbT v[N];

    static uintn zero() noexcept { uintn r; std::memset(r.v, 0, sizeof(r.v)); return r; }

    static uintn from_limb(LimbT x) noexcept { uintn r = zero(); r.v[0] = x; return r; }

    // big-endian bytes (at most byte_size; shorter ones are left-padded with zeros)
    static uintn from_be(const unsigned char* p, size_t n) noexcept
    {
        uintn r = zero();
        for (size_t i = 0; i < n; ++i) {
            const size_t bit = 8 * (n - 1 - i);
            r.v[bit / limb_bits] |= LimbT(p[i]) << (bit % limb_bits);
        }
        return r;
    }

    // little-endian bytes (at most byte_size)
    static uintn from_le(const unsigned char* p, size_t n) noexcept
    {
        uintn r = zero();
        for (size_t i = 0; i < n; ++i) r.v[i / sizeof(LimbT)] |= LimbT(p[i]) << (8 * (i % sizeof(LimbT)));
        return r;
    }

    // the n low bytes, little-endian (n at most byte_size)
    void to_le(unsigned char* p, size_t n = byte_size) const noexcept
    {
        for (size_t i = 0; i < n; ++i) p[i] = static_cast<unsigned char>(v[i / sizeof(LimbT)] >> (8 * (i % sizeof(LimbT))));
    }

    // the hexadecimal digits (spaces are skipped)
    static uintn from_hex(const char* s) noexcept
    {
        uintn r = zero();
        for (; *s; ++s) {
            int d;
            if (*s >= '0' && *s <= '9') d = *s - '0';
            else if (*s >= 'a' && *s <= 'f') d = *s - 'a' + 10;
            else if (*s >= 'A' && *s <= 'F') d = *s - 'A' + 10;
            else continue;
            for (size_t i = N - 1; i > 0; --i) r.v[i] = (r.v[i] << 4) | (r.v[i - 1] >> (limb_bits - 4));
            r.v[0] = (r.v[0] << 4) | LimbT(d);
        }
        return r;
    }

    // the n low bytes big-endian (n at most byte_size)
    void to_be(unsigned char* p, size_t n = byte_size) const noexcept
    {
        for (size_t i = 0; i < n; ++i) {
            const size_t bit = 8 * (n - 1 - i);
            p[i] = static_cast<unsigned char>(v[bit / limb_bits] >> (bit % limb_bits));
        }
    }

    bool is_zero() const noexcept
    {
        LimbT acc = 0;
        for (size_t i = 0; i < N; ++i) acc |= v[i];
        return acc == 0;
    }

    bool bit(size_t i) const noexcept { return (v[i / limb_bits] >> (i % limb_bits)) & 1; }

    size_t bit_length() const noexcept
    {
        for (size_t i = N; i-- > 0;) {
            if (v[i]) {
                size_t b = limb_bits;
                while (!((v[i] >> (b - 1)) & 1)) --b;
                return i * limb_bits + b;
            }
        }
        return 0;
    }

    friend bool operator==(uintn const& a, uintn const& b) noexcept
    {
        LimbT acc = 0;
        for (size_t i = 0; i < N; ++i) acc |= a.v[i] ^ b.v[i];
        return acc == 0;
    }
};

// -1, 0, 1
template <typename LimbT, size_t N>
inline int compare(uintn<LimbT, N> const& a, uintn<LimbT, N> const& b) noexcept
{
    for (size_t i = N; i-- > 0;) {
        if (a.v[i] != b.v[i]) return a.v[i] < b.v[i] ? -1 : 1;
    }
    return 0;
}

// r = a + b, returns the carry
template <typename LimbT, size_t N>
inline LimbT add(uintn<LimbT, N>& r, uintn<LimbT, N> const& a, uintn<LimbT, N> const& b) noexcept
{
    LimbT c = 0;
    for (size_t i = 0; i < N; ++i) r.v[i] = addc(a.v[i], b.v[i], c);
    return c;
}

// r = a - b, returns the borrow
template <typename LimbT, size_t N>
inline LimbT sub(uintn<LimbT, N>& r, uintn<LimbT, N> const& a, uintn<LimbT, N> const& b) noexcept
{
    LimbT c = 0;
    for (size_t i = 0; i < N; ++i) r.v[i] = subb(a.v[i], b.v[i], c);
    return c;
}

// r = a >> 1 with the top bit from top
template <typename LimbT, size_t N>
inline void shr1(uintn<LimbT, N>& r, uintn<LimbT, N> const& a, LimbT top = 0) noexcept
{
    constexpr size_t w = uintn<LimbT, N>::limb_bits;
    for (size_t i = 0; i + 1 < N; ++i) r.v[i] = (a.v[i] >> 1) | (a.v[i + 1] << (w - 1));
    r.v[N - 1] = (a.v[N - 1] >> 1) | (top << (w - 1));
}

}
