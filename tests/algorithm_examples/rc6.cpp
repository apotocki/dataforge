/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/rc6.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/rc6.html), the sections are named by their ids.
#include <gtest/gtest.h>

#include "../test_common.hpp"

#if DATAFORGE_TEST_FULL_SUITE

// --8<-- [start:includes]
#include <array>
#include <cstdint>
#include <iterator>
#include <span>
#include <string>
#include <string_view>

#include "dataforge/quark_push_iterator.hpp"
#include "dataforge/ciphers/rc6.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, rc6_encrypt)
{
    // --8<-- [start:encrypt]
    std::array<uint8_t, 32> const key = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
    };
    std::array<uint8_t, 16> const iv = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff };

    std::string encrypted;
    (quark_push_iterator{ int8 | rc6<32>(20, key, cbc(iv, padding_type::pkcs)) / int8 | base16l, std::back_inserter(encrypted) } << "The quick brown fox jumps over the lazy dog"sv).finish();
    // encrypted == "6be52435...5a8a4478"
    // --8<-- [end:encrypt]
    EXPECT_EQ(encrypted, "6be52435ecad3b8666fea626e149fdd605b4f9bd0ba541452074f7d73404e3dc64e334ba622af4a611b6a1ef5a8a4478"sv);
}

TEST(AlgorithmExamples, rc6_decrypt)
{
    // --8<-- [start:decrypt]
    std::array<uint8_t, 32> const key = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
    };
    std::array<uint8_t, 16> const iv = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff };
    std::array<uint8_t, 48> const data = {
        0x6b, 0xe5, 0x24, 0x35, 0xec, 0xad, 0x3b, 0x86, 0x66, 0xfe, 0xa6, 0x26, 0xe1, 0x49, 0xfd, 0xd6,
        0x05, 0xb4, 0xf9, 0xbd, 0x0b, 0xa5, 0x41, 0x45, 0x20, 0x74, 0xf7, 0xd7, 0x34, 0x04, 0xe3, 0xdc,
        0x64, 0xe3, 0x34, 0xba, 0x62, 0x2a, 0xf4, 0xa6, 0x11, 0xb6, 0xa1, 0xef, 0x5a, 0x8a, 0x44, 0x78
    };

    std::string text;
    (quark_push_iterator{ int8 / rc6<32>(20, key, cbc(iv, padding_type::pkcs)) | int8, std::back_inserter(text) } << std::span<uint8_t const>{ data }).finish();
    // text == "The quick brown fox jumps over the lazy dog"
    // --8<-- [end:decrypt]
    EXPECT_EQ(text, "The quick brown fox jumps over the lazy dog"sv);
}

TEST(AlgorithmExamples, rc6_block)
{
    // --8<-- [start:block]
    std::array<uint8_t, 32> const key = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x12, 0x23, 0x34, 0x45, 0x56, 0x67, 0x78,
        0x89, 0x9a, 0xab, 0xbc, 0xcd, 0xde, 0xef, 0xf0, 0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe
    };
    std::array<uint8_t, 16> const block = { 0x02, 0x13, 0x24, 0x35, 0x46, 0x57, 0x68, 0x79, 0x8a, 0x9b, 0xac, 0xbd, 0xce, 0xdf, 0xe0, 0xf1 };

    std::string encrypted;
    (quark_push_iterator{ int8 | rc6<32>(20, key, ecb()) / int8 | base16l, std::back_inserter(encrypted) } << std::span<uint8_t const>{ block }).finish();
    // encrypted == "c8241816f0d7e48920ad16a1674e5d48"
    // --8<-- [end:block]
    EXPECT_EQ(encrypted, "c8241816f0d7e48920ad16a1674e5d48"sv);
}

#endif
