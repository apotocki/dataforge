/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/cmac.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/cmac.html), the sections are named by their ids.
#include <gtest/gtest.h>

#include "../test_common.hpp"

#if DATAFORGE_TEST_FULL_SUITE

// --8<-- [start:includes]
#include <algorithm>
#include <array>
#include <cstdint>
#include <iterator>
#include <span>
#include <string>
#include <string_view>

#include "dataforge/quark_push_iterator.hpp"
#include "dataforge/ciphers/cmac.hpp"
#include "dataforge/ciphers/aes.hpp"
#include "dataforge/ciphers/des.hpp"
#include "dataforge/ciphers/kuznyechik.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, cmac_rfc4493)
{
    // --8<-- [start:rfc4493]
    std::array<uint8_t, 16> const key = { 0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c };
    std::array<uint8_t, 16> const msg = { 0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a };

    std::string tag;
    (quark_push_iterator{ int8 | cmac(aes(128, key)) | base16l, std::back_inserter(tag) } << std::span{ msg }).finish();
    // tag == "070a16b4...d04a287c": RFC 4493, example 2
    // --8<-- [end:rfc4493]
    EXPECT_EQ(tag, "070a16b46b4d4144f79bdd9dd04a287c"sv);
}

TEST(AlgorithmExamples, cmac_part)
{
    // --8<-- [start:part]
    std::array<uint8_t, 16> const key = { 0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c };
    std::array<uint8_t, 64> const file = {
        0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a,
        0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51,
        0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4, 0x11, 0xe5, 0xfb, 0xc1, 0x19, 0x1a, 0x0a, 0x52, 0xef,
        0xf6, 0x9f, 0x24, 0x45, 0xdf, 0x4f, 0x9b, 0x17, 0xad, 0x2b, 0x41, 0x7b, 0xe6, 0x6c, 0x37, 0x10
    };

    std::string tag;
    quark_push_iterator it{ int8 | cmac(aes(128, key)) | base16l, std::back_inserter(tag) };
    it << std::span{ file }.subspan(0, 40); // the selection: offset 0, size 40
    it.finish();                             // the tag is written here
    // tag == "dfa66747...1497c827": RFC 4493, example 3
    // --8<-- [end:part]
    EXPECT_EQ(tag, "dfa66747de9ae63030ca32611497c827"sv);
}

TEST(AlgorithmExamples, cmac_aes256)
{
    // --8<-- [start:aes256]
    std::array<uint8_t, 32> const key = {
        0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d, 0x77, 0x81,
        0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14, 0xdf, 0xf4
    };
    std::array<uint8_t, 16> const msg = { 0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a };

    std::string tag;
    // 128 is AES's block in bits; the 32-byte key makes it AES-256
    (quark_push_iterator{ int8 | cmac(aes(128, key)) | base16l, std::back_inserter(tag) } << std::span{ msg }).finish();
    // tag == "28a7023f...8c37c35c": NIST SP 800-38B, AES-256
    // --8<-- [end:aes256]
    EXPECT_EQ(tag, "28a7023f452e8f82bd4bf28d8c37c35c"sv);
}

TEST(AlgorithmExamples, cmac_tdea)
{
    // --8<-- [start:tdea]
    std::array<uint8_t, 24> const key = {
        0x8a, 0xa8, 0x3b, 0xf8, 0xcb, 0xda, 0x10, 0x62,
        0x0b, 0xc1, 0xbf, 0x19, 0xfb, 0xb6, 0xcd, 0x58,
        0xbc, 0x31, 0x3d, 0x4a, 0x37, 0x1c, 0xa8, 0xb5
    };
    std::array<uint8_t, 8> const msg = { 0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96 };

    std::string tag;
    (quark_push_iterator{ int8 | cmac(des(3, key)) | base16l, std::back_inserter(tag) } << std::span{ msg }).finish();
    // tag == "8e8f293136283797": NIST SP 800-38B, TDEA with three keys
    // --8<-- [end:tdea]
    EXPECT_EQ(tag, "8e8f293136283797"sv);
}

TEST(AlgorithmExamples, cmac_gost)
{
    // --8<-- [start:gost]
    std::array<uint8_t, 32> const key = {
        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef
    };
    std::array<uint8_t, 64> const msg = {
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x00, 0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88,
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xee, 0xff, 0x0a,
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xee, 0xff, 0x0a, 0x00,
        0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xee, 0xff, 0x0a, 0x00, 0x11
    };

    std::string tag;
    (quark_push_iterator{ int8 | cmac(kuznyechik(key), 8) | base16l, std::back_inserter(tag) } << std::span{ msg }).finish();
    // tag == "336f4d296059fbe3": GOST R 34.13-2015, A.1.6
    // --8<-- [end:gost]
    EXPECT_EQ(tag, "336f4d296059fbe3"sv);
}

TEST(AlgorithmExamples, cmac_shortkey)
{
    // --8<-- [start:shortkey]
    std::array<uint8_t, 16> key{};     // AES-128's 16 bytes: the text, then zeros
    std::ranges::copy("secret"sv, key.begin());

    std::string tag;
    (quark_push_iterator{ int8 | cmac(aes(128, key)) | base16l, std::back_inserter(tag) } << "abc"sv).finish();
    // tag == "bb6c9a1f...5f316987"
    // --8<-- [end:shortkey]
    EXPECT_EQ(tag, "bb6c9a1f74de9a78095ca0845f316987"sv);
}

TEST(AlgorithmExamples, cmac_empty)
{
    // --8<-- [start:empty]
    std::array<uint8_t, 16> const key = { 0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c };

    std::string tag;
    quark_push_iterator{ int8 | cmac(aes(128, key)) | base16l, std::back_inserter(tag) }.finish();
    // tag == "bb1d6929...9b756746": RFC 4493, example 1
    // --8<-- [end:empty]
    EXPECT_EQ(tag, "bb1d6929e95937287fa37d129b756746"sv);
}

#endif
