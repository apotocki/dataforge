/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/

// Folding with PCLMULQDQ; included by crc32.hpp

#include <immintrin.h>
#if defined(_MSC_VER)
#include <intrin.h>
#endif

#if defined(__GNUC__) || defined(__clang__)
#   define DATAFORGE_PCLMUL_TARGET __attribute__((target("pclmul,ssse3")))
#else
#   define DATAFORGE_PCLMUL_TARGET
#endif

namespace dataforge::crc_detail {

inline bool crc32_has_clmul() noexcept
{
#if DATAFORGE_ACCEL_IMPL == DATAFORGE_ACCEL_AUTODETECT_MODE
    static const bool has = []() -> bool {
#   if defined(__GNUC__) || defined(__clang__)
        return __builtin_cpu_supports("pclmul") && __builtin_cpu_supports("ssse3");
#   else
        // CPUID leaf 1, ECX: bit 1 - PCLMULQDQ, bit 9 - SSSE3
        int regs[4] = { 0, 0, 0, 0 };
        __cpuid(regs, 1);
        return (regs[2] & (1 << 1)) != 0 && (regs[2] & (1 << 9)) != 0;
#   endif
    }();
    return has;
#else
    return true; // the forced profiles: every CPU with SHA-NI or AVX-512 has it
#endif
}

// 16 bytes of the data; not reflected - the first byte is the highest
template <bool ReflectedV>
DATAFORGE_PCLMUL_TARGET
inline __m128i crc32_load(const unsigned char* p) noexcept
{
    const __m128i v = _mm_loadu_si128(reinterpret_cast<const __m128i*>(p));
    if constexpr (ReflectedV) return v;
    else return _mm_shuffle_epi8(v, _mm_set_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15));
}

// x carried over the distance of k, onto the data there
DATAFORGE_PCLMUL_TARGET
inline __m128i crc32_fold_step(__m128i x, __m128i k, __m128i data) noexcept
{
    return _mm_xor_si128(data, _mm_xor_si128(_mm_clmulepi64_si128(x, k, 0x00), _mm_clmulepi64_si128(x, k, 0x11)));
}

// len: a multiple of 16, at least 64
template <bool ReflectedV>
DATAFORGE_PCLMUL_TARGET
inline uint32_t crc32_fold(crc32_constants const& constants, uint32_t crc, const unsigned char* p, size_t len) noexcept
{
    const int r = static_cast<int>(crc);
    __m128i x0 = _mm_xor_si128(crc32_load<ReflectedV>(p), ReflectedV ? _mm_set_epi32(0, 0, 0, r) : _mm_set_epi32(r, 0, 0, 0));
    __m128i x1 = crc32_load<ReflectedV>(p + 16);
    __m128i x2 = crc32_load<ReflectedV>(p + 32);
    __m128i x3 = crc32_load<ReflectedV>(p + 48);
    p += 64;
    len -= 64;

    const __m128i k64 = _mm_load_si128(reinterpret_cast<const __m128i*>(constants.fold64));
    for (; len >= 64; p += 64, len -= 64) {
        x0 = crc32_fold_step(x0, k64, crc32_load<ReflectedV>(p));
        x1 = crc32_fold_step(x1, k64, crc32_load<ReflectedV>(p + 16));
        x2 = crc32_fold_step(x2, k64, crc32_load<ReflectedV>(p + 32));
        x3 = crc32_fold_step(x3, k64, crc32_load<ReflectedV>(p + 48));
    }

    const __m128i k16 = _mm_load_si128(reinterpret_cast<const __m128i*>(constants.fold16));
    x0 = crc32_fold_step(x0, k16, x1);
    x0 = crc32_fold_step(x0, k16, x2);
    x0 = crc32_fold_step(x0, k16, x3);
    for (; len >= 16; p += 16, len -= 16) x0 = crc32_fold_step(x0, k16, crc32_load<ReflectedV>(p));

    // 16 bytes with the same CRC as all the data (the register starts from 0: it is in them already)
    alignas(16) unsigned char rest[16];
    _mm_store_si128(reinterpret_cast<__m128i*>(rest), x0);
    _mm_store_si128(reinterpret_cast<__m128i*>(rest), crc32_load<ReflectedV>(rest)); // in the order of the data
    return crc32_slice8<ReflectedV>(constants, 0, rest, 16);
}

}

#undef DATAFORGE_PCLMUL_TARGET
