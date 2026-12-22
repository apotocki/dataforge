/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/tea.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/tea.html), the sections are named by their ids.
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
#include "dataforge/ciphers/tea.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, tea_encrypt)
{
    // --8<-- [start:encrypt]
    std::array<uint8_t, 16> const key = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    std::array<uint8_t, 8> const iv = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7 };

    std::string encrypted;
    (quark_push_iterator{ int8 | tea(key, cbc(iv, padding_type::pkcs)) / int8 | base16l, std::back_inserter(encrypted) } << "The quick brown fox jumps over the lazy dog"sv).finish();
    // encrypted == "fac3e022...ce99cf11"
    // --8<-- [end:encrypt]
    EXPECT_EQ(encrypted, "fac3e0222a548f5d8520595a7cf8f9668b2087df443c7008112b986567cb7a28b1571002e48bca575000ca24ce99cf11"sv);
}

TEST(AlgorithmExamples, tea_decrypt)
{
    // --8<-- [start:decrypt]
    std::array<uint8_t, 16> const key = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    std::array<uint8_t, 8> const iv = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7 };
    std::array<uint8_t, 48> const data = {
        0xfa, 0xc3, 0xe0, 0x22, 0x2a, 0x54, 0x8f, 0x5d, 0x85, 0x20, 0x59, 0x5a, 0x7c, 0xf8, 0xf9, 0x66,
        0x8b, 0x20, 0x87, 0xdf, 0x44, 0x3c, 0x70, 0x08, 0x11, 0x2b, 0x98, 0x65, 0x67, 0xcb, 0x7a, 0x28,
        0xb1, 0x57, 0x10, 0x02, 0xe4, 0x8b, 0xca, 0x57, 0x50, 0x00, 0xca, 0x24, 0xce, 0x99, 0xcf, 0x11
    };

    std::string text;
    (quark_push_iterator{ int8 / tea(key, cbc(iv, padding_type::pkcs)) | int8, std::back_inserter(text) } << std::span<uint8_t const>{ data }).finish();
    // text == "The quick brown fox jumps over the lazy dog"
    // --8<-- [end:decrypt]
    EXPECT_EQ(text, "The quick brown fox jumps over the lazy dog"sv);
}

TEST(AlgorithmExamples, tea_block)
{
    // --8<-- [start:block]
    std::array<uint8_t, 16> const key = { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    std::array<uint8_t, 8> const block = { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };

    std::string encrypted;
    (quark_push_iterator{ int8 | tea(key, ecb()) / int8 | base16l, std::back_inserter(encrypted) } << std::span<uint8_t const>{ block }).finish();
    // encrypted == "41ea3a0a94baa940"
    // --8<-- [end:block]
    EXPECT_EQ(encrypted, "41ea3a0a94baa940"sv);
}

TEST(AlgorithmExamples, tea_xtea)
{
    // --8<-- [start:xtea]
    std::array<uint8_t, 16> const key = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    std::array<uint8_t, 8> const iv = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7 };

    std::string encrypted;
    (quark_push_iterator{ int8 | xtea(key, cbc(iv, padding_type::pkcs)) / int8 | base16l, std::back_inserter(encrypted) } << "The quick brown fox jumps over the lazy dog"sv).finish();
    // encrypted == "73931e29...197834d7"
    // --8<-- [end:xtea]
    EXPECT_EQ(encrypted, "73931e2919d2cd6d635dd3590b21c9421a0d1deba4cd8798221ff9400597b0cb432f2a91ab06649b9d8cbc65197834d7"sv);
}

#endif
