/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/hight.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/hight.html), the sections are named by their ids.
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
#include "dataforge/ciphers/hight.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, hight_encrypt)
{
    // --8<-- [start:encrypt]
    std::array<uint8_t, 16> const key = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    std::array<uint8_t, 8> const iv = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7 };

    std::string encrypted;
    (quark_push_iterator{ int8 | hight(key, cbc(iv, padding_type::pkcs)) / int8 | base16l, std::back_inserter(encrypted) } << "The quick brown fox jumps over the lazy dog"sv).finish();
    // encrypted == "948e2d78...0e09124c"
    // --8<-- [end:encrypt]
    EXPECT_EQ(encrypted, "948e2d78f25aed75b817ab179a1b194b6abc42210edbcc951c89091a3d992720ba85cec91b56e810d43388900e09124c"sv);
}

TEST(AlgorithmExamples, hight_decrypt)
{
    // --8<-- [start:decrypt]
    std::array<uint8_t, 16> const key = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    std::array<uint8_t, 8> const iv = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7 };
    std::array<uint8_t, 48> const data = {
        0x94, 0x8e, 0x2d, 0x78, 0xf2, 0x5a, 0xed, 0x75, 0xb8, 0x17, 0xab, 0x17, 0x9a, 0x1b, 0x19, 0x4b,
        0x6a, 0xbc, 0x42, 0x21, 0x0e, 0xdb, 0xcc, 0x95, 0x1c, 0x89, 0x09, 0x1a, 0x3d, 0x99, 0x27, 0x20,
        0xba, 0x85, 0xce, 0xc9, 0x1b, 0x56, 0xe8, 0x10, 0xd4, 0x33, 0x88, 0x90, 0x0e, 0x09, 0x12, 0x4c
    };

    std::string text;
    (quark_push_iterator{ int8 / hight(key, cbc(iv, padding_type::pkcs)) | int8, std::back_inserter(text) } << std::span<uint8_t const>{ data }).finish();
    // text == "The quick brown fox jumps over the lazy dog"
    // --8<-- [end:decrypt]
    EXPECT_EQ(text, "The quick brown fox jumps over the lazy dog"sv);
}

TEST(AlgorithmExamples, hight_block)
{
    // --8<-- [start:block]
    std::array<uint8_t, 16> const key = { 0x88, 0xe3, 0x4f, 0x8f, 0x08, 0x17, 0x79, 0xf1, 0xe9, 0xf3, 0x94, 0x37, 0x0a, 0xd4, 0x05, 0x89 };
    std::array<uint8_t, 8> const block = { 0xd7, 0x6d, 0x0d, 0x18, 0x32, 0x7e, 0xc5, 0x62 };

    std::string encrypted;
    (quark_push_iterator{ int8 | hight(key, ecb()) / int8 | base16l, std::back_inserter(encrypted) } << std::span<uint8_t const>{ block }).finish();
    // encrypted == "e4bc2e312277e4dd"
    // --8<-- [end:block]
    EXPECT_EQ(encrypted, "e4bc2e312277e4dd"sv);
}

#endif
