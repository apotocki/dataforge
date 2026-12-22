/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/

// AArch64: folding with PMULL and the CRC32 instructions; included by crc32.hpp

#include <arm_neon.h>
#if !defined(__clang__)
#include <arm_acle.h>
#endif
#include <cstring>

#if DATAFORGE_ACCEL_IMPL == DATAFORGE_ACCEL_AUTODETECT_MODE
#   if defined(__linux__)
#       include <sys/auxv.h>
#   elif defined(__APPLE__)
#       include <sys/sysctl.h>
#   endif
#endif

namespace dataforge::crc_detail {

inline bool crc32_has_clmul() noexcept
{
#if DATAFORGE_ACCEL_IMPL != DATAFORGE_ACCEL_AUTODETECT_MODE || defined(__ARM_FEATURE_AES) || defined(__APPLE__)
    return true; // a part of the crypto extension, as SHA2 of the forced profiles; every 64-bit CPU of Apple has it
#elif defined(__linux__)
    static const bool has = (getauxval(16 /*AT_HWCAP*/) & (1UL << 4) /*HWCAP_PMULL*/) != 0;
    return has;
#else
    return false;
#endif
}

inline bool crc32_has_instructions() noexcept
{
#if defined(__ARM_FEATURE_CRC32)
    return true;
#elif DATAFORGE_ACCEL_IMPL != DATAFORGE_ACCEL_AUTODETECT_MODE
    return DATAFORGE_ACCEL_ARM_USE_SHA512_EXT != 0; // ARMv8.1 on has them, ARMv8.0 may lack them
#elif defined(__linux__)
    static const bool has = (getauxval(16 /*AT_HWCAP*/) & (1UL << 7) /*HWCAP_CRC32*/) != 0;
    return has;
#elif defined(__APPLE__)
    static const bool has = []() -> bool {
        int val = 0;
        size_t sz = sizeof(val);
        return sysctlbyname("hw.optional.armv8_crc32", &val, &sz, nullptr, 0) == 0 && val != 0;
    }();
    return has;
#else
    return false;
#endif
}

// CRC-32 (the polynomial of ZIP) or CRC-32C
template <bool CastagnoliV>
__attribute__((target("+crc")))
inline uint32_t crc32_instructions(uint32_t crc, const unsigned char* p, size_t len) noexcept
{
    for (; len >= 8; p += 8, len -= 8) {
        uint64_t v;
        std::memcpy(&v, p, 8);
#if defined(__clang__)
        if constexpr (CastagnoliV) crc = __builtin_arm_crc32cd(crc, v);
        else crc = __builtin_arm_crc32d(crc, v);
#else
        if constexpr (CastagnoliV) crc = __crc32cd(crc, v);
        else crc = __crc32d(crc, v);
#endif
    }
    for (; len; ++p, --len) {
#if defined(__clang__)
        if constexpr (CastagnoliV) crc = __builtin_arm_crc32cb(crc, *p);
        else crc = __builtin_arm_crc32b(crc, *p);
#else
        if constexpr (CastagnoliV) crc = __crc32cb(crc, *p);
        else crc = __crc32b(crc, *p);
#endif
    }
    return crc;
}

// 16 bytes of the data; not reflected - the first byte is the highest
template <bool ReflectedV>
inline uint8x16_t crc32_load(const unsigned char* p) noexcept
{
    const uint8x16_t v = vld1q_u8(p);
    if constexpr (ReflectedV) return v;
    else {
        const uint8x16_t r = vrev64q_u8(v);
        return vextq_u8(r, r, 8);
    }
}

// x carried over the distance of k, onto the data there
__attribute__((target("+aes")))
inline uint8x16_t crc32_fold_step(uint8x16_t x, poly64x2_t k, uint8x16_t data) noexcept
{
    const poly64x2_t v = vreinterpretq_p64_u8(x);
    const uint8x16_t low = vreinterpretq_u8_p128(vmull_p64(vgetq_lane_p64(v, 0), vgetq_lane_p64(k, 0)));
    const uint8x16_t high = vreinterpretq_u8_p128(vmull_high_p64(v, k));
    return veorq_u8(data, veorq_u8(low, high));
}

// len: a multiple of 16, at least 64
template <bool ReflectedV>
__attribute__((target("+aes")))
inline uint32_t crc32_fold(crc32_constants const& constants, uint32_t crc, const unsigned char* p, size_t len) noexcept
{
    const uint32x4_t r = ReflectedV ? vsetq_lane_u32(crc, vdupq_n_u32(0), 0) : vsetq_lane_u32(crc, vdupq_n_u32(0), 3);
    uint8x16_t x0 = veorq_u8(crc32_load<ReflectedV>(p), vreinterpretq_u8_u32(r));
    uint8x16_t x1 = crc32_load<ReflectedV>(p + 16);
    uint8x16_t x2 = crc32_load<ReflectedV>(p + 32);
    uint8x16_t x3 = crc32_load<ReflectedV>(p + 48);
    p += 64;
    len -= 64;

    const poly64x2_t k64 = vreinterpretq_p64_u64(vld1q_u64(constants.fold64));
    for (; len >= 64; p += 64, len -= 64) {
        x0 = crc32_fold_step(x0, k64, crc32_load<ReflectedV>(p));
        x1 = crc32_fold_step(x1, k64, crc32_load<ReflectedV>(p + 16));
        x2 = crc32_fold_step(x2, k64, crc32_load<ReflectedV>(p + 32));
        x3 = crc32_fold_step(x3, k64, crc32_load<ReflectedV>(p + 48));
    }

    const poly64x2_t k16 = vreinterpretq_p64_u64(vld1q_u64(constants.fold16));
    x0 = crc32_fold_step(x0, k16, x1);
    x0 = crc32_fold_step(x0, k16, x2);
    x0 = crc32_fold_step(x0, k16, x3);
    for (; len >= 16; p += 16, len -= 16) x0 = crc32_fold_step(x0, k16, crc32_load<ReflectedV>(p));

    // 16 bytes with the same CRC as all the data (the register starts from 0: it is in them already)
    unsigned char rest[16];
    vst1q_u8(rest, x0);
    vst1q_u8(rest, crc32_load<ReflectedV>(rest)); // in the order of the data
    return crc32_slice8<ReflectedV>(constants, 0, rest, 16);
}

}
