/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

#include <string>
#include <vector>
#include <utility>
#include <iterator>
#include <iostream>
#include <span>

#include <gtest/gtest.h>

#ifdef ADDITIONAL_TEST_HEADER
#   include ADDITIONAL_TEST_HEADER
#endif

#ifndef DO_NOT_HAVE_RANGES
#   include <ranges>
#endif

#include "dataforge/quark_push_iterator.hpp"
#include "dataforge/quark_pull_iterator.hpp"
#include "dataforge/detail/config.hpp"

// ---------------------------------------------------------------------------
// Acceleration availability macros for test guards.
//
// Wrap tests that exercise a specific accelerated implementation in:
//
//   #if DATAFORGE_TEST_HAS_X86_SHA
//   TEST(Sha256Test, ShaNeAccel) { ... }
//   #endif
//
// AUTO profile includes all guards because at runtime the best available
// backend is selected — every accelerated code path can potentially execute.
//
// Hierarchy (each level implies all levels below it):
//   X86:  X86_SHA_NI  ⊂  X86_AVX512
//   ARM:  ARM_NEON  ⊂  ARM_SHA  ⊂  ARM_CRYPTO
// ---------------------------------------------------------------------------

// x86 SHA-NI: SHA-1, SHA-224, SHA-256 via Intel SHA Extensions.
#define DATAFORGE_TEST_HAS_X86_SHA ( \
    DATAFORGE_ACCEL_PROFILE == DATAFORGE_PROFILE_X86_SHA_NI || \
    DATAFORGE_ACCEL_PROFILE == DATAFORGE_PROFILE_X86_AVX512 || \
    DATAFORGE_ACCEL_PROFILE == DATAFORGE_PROFILE_AUTO)

// x86 AVX-512: SHA-224/256 AVX-512 schedule + SHA-384/512 AVX-512 schedule.
#define DATAFORGE_TEST_HAS_X86_AVX512 ( \
    DATAFORGE_ACCEL_PROFILE == DATAFORGE_PROFILE_X86_AVX512 || \
    DATAFORGE_ACCEL_PROFILE == DATAFORGE_PROFILE_AUTO)

// AArch64 NEON: vectorised SHA-384/512 message schedule (all AArch64 CPUs).
#define DATAFORGE_TEST_HAS_ARM_NEON ( \
    DATAFORGE_ACCEL_PROFILE == DATAFORGE_PROFILE_ARM_NEON   || \
    DATAFORGE_ACCEL_PROFILE == DATAFORGE_PROFILE_ARM_SHA    || \
    DATAFORGE_ACCEL_PROFILE == DATAFORGE_PROFILE_ARM_CRYPTO || \
    DATAFORGE_ACCEL_PROFILE == DATAFORGE_PROFILE_AUTO)

// AArch64 SHA2 crypto ext: SHA-1, SHA-224, SHA-256 (ARMv8-A+crypto).
#define DATAFORGE_TEST_HAS_ARM_SHA ( \
    DATAFORGE_ACCEL_PROFILE == DATAFORGE_PROFILE_ARM_SHA    || \
    DATAFORGE_ACCEL_PROFILE == DATAFORGE_PROFILE_ARM_CRYPTO || \
    DATAFORGE_ACCEL_PROFILE == DATAFORGE_PROFILE_AUTO)

// AArch64 SHA-512 hw ext: SHA-384/512 via ARMv8.2-A SHA-512 extension.
#define DATAFORGE_TEST_HAS_ARM_CRYPTO ( \
    DATAFORGE_ACCEL_PROFILE == DATAFORGE_PROFILE_ARM_CRYPTO || \
    DATAFORGE_ACCEL_PROFILE == DATAFORGE_PROFILE_AUTO)

// Any SHA acceleration is active — SHA-1/SHA-2 tests exercise the accelerated
// block function and are worth running even outside the full suite.
#define DATAFORGE_TEST_HAS_SHA_ACCEL ( \
    DATAFORGE_TEST_HAS_X86_SHA    || \
    DATAFORGE_TEST_HAS_ARM_NEON   || \
    DATAFORGE_TEST_HAS_ARM_SHA    || \
    DATAFORGE_TEST_HAS_ARM_CRYPTO)

// Full algorithm suite: run all tests regardless of acceleration.
// True for AUTO (runtime detection covers every path) and SCALAR (baseline).
// Forced ISA profiles only need to run the algorithms they actually accelerate.
#define DATAFORGE_TEST_FULL_SUITE ( \
    DATAFORGE_ACCEL_PROFILE == DATAFORGE_PROFILE_AUTO || \
    DATAFORGE_ACCEL_PROFILE == DATAFORGE_PROFILE_SCALAR)

template <typename RangeT1, typename RangeT2>
bool equal_to(RangeT1 const& l, RangeT2 const& r)
{
    if (std::size(l) != std::size(r)) return false;
    return std::equal(std::begin(l), std::end(l), std::begin(r));
}

template <typename ConverterChainT, typename IRangeT>
void conv_push_exception_test(ConverterChainT enc, IRangeT&& input, std::string_view expstr, std::string const& descr = "")
{
    bool has_exception = true;
    try {
        using namespace dataforge;

        using cvt_tuple_type = typename ConverterChainT::cvt_tuple_type;
        using output_element_type = typename std::tuple_element_t<std::tuple_size_v<cvt_tuple_type> - 1, cvt_tuple_type>::output_element_type;

        std::vector<output_element_type> result;
        quark_push_iterator cvt_it{ std::move(enc), std::back_inserter(result) };

        using input_element_type = typename decltype(cvt_it)::converter_type::input_element_type;
        last_provider<input_element_type, std::remove_cvref_t<IRangeT>> provider{std::forward<IRangeT>(input)};
        for (auto sp = provider(); !sp.empty(); cvt_it << sp, sp = provider());

        cvt_it.finish();
        has_exception = false;
    } catch (std::exception const& e) {
        has_exception = std::string_view(e.what()).starts_with(expstr);
        EXPECT_TRUE(has_exception) << "ERROR in PUSH TEST(" << descr << "), wrong exception: '" << e.what() << "' instead of '" << expstr << "'";
    }
    EXPECT_TRUE(has_exception) << "ERROR in PUSH TEST(" << descr << "): the exception '" << expstr << "' was expected";
}

template <typename ConverterChainT, typename IRangeT>
void conv_pull_exception_test(ConverterChainT enc, IRangeT&& input, std::string_view expstr, std::string const& descr = "")
{
    bool has_exception = true;
    try {
        using namespace dataforge;
        quark_pull_iterator cvt_it{ std::move(enc), std::move(input) };
        *cvt_it;
        has_exception = false;
    } catch (std::exception const& e) {
        has_exception = std::string_view(e.what()).starts_with(expstr);
        EXPECT_TRUE(has_exception) << "ERROR in PULL TEST(" << descr << "), wrong exception: '" << e.what() << "' instead of '" << expstr << "'";
    }
    EXPECT_TRUE(has_exception) << "ERROR in PULL TEST(" << descr << "): the exception '" << expstr << "' was expected";
}

#define CONV_PUSH_EXCEPTION_TEST(conv, rng, exp) conv_push_exception_test(conv, rng, exp, #conv)
#define CONV_PULL_EXCEPTION_TEST(conv, rng, exp) conv_pull_exception_test(conv, rng, exp, #conv)
#define CONV_EXCEPTION_TEST(conv, rng, exp) conv_push_exception_test(conv, rng, exp, #conv); conv_pull_exception_test(conv, rng, exp, #conv)

template <typename ConverterChainT, typename IRangeT, typename RRangeT>
void dataforge_push_test(ConverterChainT enc, IRangeT && input, RRangeT expected_result, std::string const& descr = "")
{
    try {
        using namespace dataforge;

        using rit_t = std::ranges::iterator_t<RRangeT>;
        using r_element_type = typename std::iterator_traits<rit_t>::value_type;
        std::vector<r_element_type> result;

        quark_push_iterator cvt_it{std::move(enc), std::back_inserter(result)};

        using input_element_type = typename decltype(cvt_it)::converter_type::input_element_type;
        last_provider<input_element_type, std::remove_cvref_t<IRangeT>> provider{std::forward<IRangeT>(input)};
        for (auto sp = provider(); !sp.empty(); cvt_it << sp, sp = provider());
        
        cvt_it.finish();

        bool test_result = equal_to(result, expected_result);
        if (!test_result) {
            EXPECT_TRUE(test_result) << "ERROR in PUSH TEST (" << descr << ") : ranges are different";
        }
    } catch (std::exception const& e) {
        GTEST_FAIL() << "ERROR in (" << descr << ") : " << e.what();
    }
}

template <typename ConverterChainT, typename IRangeT, typename RRangeT>
void dataforge_pull_test(ConverterChainT enc, IRangeT && input, RRangeT expected_result, std::string const& descr = "")
{
    try {
        using namespace dataforge;

        using rit_t = std::ranges::iterator_t<RRangeT>;
        using r_element_type = typename std::iterator_traits<rit_t>::value_type;
        std::vector<r_element_type> result;

        auto cvt_it = quark_pull_iterator{ std::move(enc), input };
        for (auto sp = *cvt_it; !sp.empty(); sp = *cvt_it) {
            result.insert(result.end(), sp.begin(), sp.end());
            ++cvt_it;
        }
        cvt_it.reset(input); // just to test 'reset'

        bool test_result = equal_to(result, expected_result);
        if (!test_result) {
            EXPECT_TRUE(test_result) << "ERROR in PULL TEST (" << descr << ") : ranges are different";
        }
    } catch (std::exception const& e) {
        GTEST_FAIL() << "ERROR in (" << descr << ") : " << e.what();
    }
}

#define DATAFORGE_PUSH_TEST(conv, rng, exp) dataforge_push_test(conv, rng, exp, #conv)
#define DATAFORGE_PULL_TEST(conv, rng, exp) dataforge_pull_test(conv, rng, exp, #conv)
#define DATAFORGE_TEST(conv, rng, exp) dataforge_push_test(conv, rng, exp, #conv); dataforge_pull_test(conv, rng, exp, #conv)

template <typename ConverterT, typename TestSetT>
void conv_push_test_set(ConverterT enc, TestSetT const& ts, std::string const& descr = "")
{
    for (size_t i = 0; i < sizeof(ts.testtext) / sizeof(char*); ++i)
    {
        std::string in{ ts.testtext[i] };
        std::string check{ ts.expresults[i] };
        dataforge_push_test(std::move(enc), in, std::span{ check }, descr);
    }
}

template <typename ConverterT, typename TestSetT>
void conv_pull_test_set(ConverterT enc, TestSetT const& ts, std::string const& descr = "")
{
    for (size_t i = 0; i < sizeof(ts.testtext) / sizeof(char*); ++i)
    {
        std::string in{ ts.testtext[i] };
        std::string check{ ts.expresults[i] };
        dataforge_pull_test(std::move(enc), in, std::span{ check }, descr);
    }
}

#define DATAFORGE_PUSH_TEST_SET(conv, ts) conv_push_test_set(conv, ts, #conv)
#define DATAFORGE_PULL_TEST_SET(conv, ts) conv_pull_test_set(conv, ts, #conv)
#define DATAFORGE_TEST_SET(conv, ts) conv_push_test_set(conv, ts, #conv); conv_pull_test_set(conv, ts, #conv)

namespace dataforge {

void generic_base_test();
void base16_test();
void base32_test();
void base58_test();
void base64_test();
void ascii85_test();
void z85_test();
void base_xx_pull_test();
void endian_encoding_test();

void utf_test();
void utf_ill_formed_test();
void grapheme_break_test();
void icu_test();

void bsd_checksum_test();
void adler32_test();
void crc_test();
void crc32_backends_test();

void md2_test();
void md4_test();
void md5_test();
void md6_test();
void ripemd_test();
void sha1_test();
void sha2_test();
void sha3_test();
void tiger_test();
void gost_test();
void streebog_test();
void belt_hash_test();
void whirlpool_test();
void blake_test();
void hmac_test();
void pbkdf2_test();
void hkdf_test();
void siphash_test();
void kmac_test();
void scrypt_test();
void argon2_test();
void ccm_test();
void key_wrap_test();
void cmac_test();
void gmac_test();
void xsalsa20_poly1305_test();
void ascon_test();
void aegis_test();
void aegis_x_test();
void lea_test();
void hight_test();
void kalyna_test();
void kalyna_dstu_test();
void ctr_acpkm_test();
void pbe_test();
void simon_test();
void speck_test();
void blake3_test();
void blake2sp_test();
void kupyna_test();
void skein_test();
void legacy_ciphers_test();
void estream_test();
void sm3_test();
void zuc_test();
void sm2_test();
void sm9_test();
void sm9_formats_test();
void curve25519_test();
void curve448_test();
void ecdsa_test();
void gost3410_test();
void keys_test();
void rsa_test();
void dsa_test();
void dh_test();
void ml_kem_test();
void ml_dsa_test();
void slh_dsa_test();
void hybrid_kem_test();
void composite_sig_test();
void composite_kem_test();
void progress_test();
void any_key_test();
void crypto_box_test();
void gost_kdf_test();
void cts_test();
void cfb_segment_test();
void ocb_test();
void eax_test();
void siv_test();
void gcm_siv_test();
void param_lifetime_test();
void padding_test();
void stream_zero_padding_test();

void blowfish_test();
void rc2_test();
void rc4_test();
void rc5_test();
void rc6_test();
void des_test();
void aes_test();
void belt_test();
void magma_test();
void gcm_test();
void mgm_test();
void belt_aead_test();
void belt_ext_test();
void belt_fmt_test();
void cipher_mode_objects_test();
void kuznyechik_test();
void chacha20_test();
void poly1305_test();
void chacha20_poly1305_test();
void salsa20_test();
void sm4_test();
void camellia_test();
void aria_test();
void seed_test();
void twofish_test();
void serpent_test();
void cast5_test();
void idea_test();
void xts_test();

void group_test();
void deflate_test();
void bzip2_test();
void lzma_test();
void lz4_test();
void zstd_test();
void output_patch_test();
void arj_test();
void arj_write_test();
void rar_test();
void rar_encryption_test();
void rar4_test();
void rar4_encryption_test();

}
