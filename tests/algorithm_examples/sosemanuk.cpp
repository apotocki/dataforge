/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/sosemanuk.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/sosemanuk.html), the sections are named by their ids.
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
#include "dataforge/ciphers/sosemanuk.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, sosemanuk_encrypt)
{
    // --8<-- [start:encrypt]
    std::array<uint8_t, 32> const key = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
    };
    std::array<uint8_t, 16> const iv = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff };

    std::string encrypted;
    (quark_push_iterator{ int8 | sosemanuk(key, iv) / int8 | base16l, std::back_inserter(encrypted) } << "The quick brown fox jumps over the lazy dog"sv).finish();
    // encrypted == "d5049aea...20957f0f"
    // --8<-- [end:encrypt]
    EXPECT_EQ(encrypted, "d5049aeac8fa5b4daa7b71cd2f544e6cb348f4368236858646716190d335c4cb4b6d25ba14462320957f0f"sv);
}

TEST(AlgorithmExamples, sosemanuk_decrypt)
{
    // --8<-- [start:decrypt]
    std::array<uint8_t, 32> const key = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
    };
    std::array<uint8_t, 16> const iv = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff };
    std::array<uint8_t, 43> const data = {
        0xd5, 0x04, 0x9a, 0xea, 0xc8, 0xfa, 0x5b, 0x4d, 0xaa, 0x7b, 0x71, 0xcd, 0x2f, 0x54, 0x4e, 0x6c,
        0xb3, 0x48, 0xf4, 0x36, 0x82, 0x36, 0x85, 0x86, 0x46, 0x71, 0x61, 0x90, 0xd3, 0x35, 0xc4, 0xcb,
        0x4b, 0x6d, 0x25, 0xba, 0x14, 0x46, 0x23, 0x20, 0x95, 0x7f, 0x0f
    };

    std::string text;
    (quark_push_iterator{ int8 / sosemanuk(key, iv) | int8, std::back_inserter(text) } << std::span<uint8_t const>{ data }).finish();
    // text == "The quick brown fox jumps over the lazy dog"
    // --8<-- [end:decrypt]
    EXPECT_EQ(text, "The quick brown fox jumps over the lazy dog"sv);
}

TEST(AlgorithmExamples, sosemanuk_known)
{
    // --8<-- [start:known]
    std::array<uint8_t, 5> const key = { 0xa7, 0xc0, 0x83, 0xfe, 0xb7 };
    std::array<uint8_t, 16> const iv = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff };
    std::array<uint8_t, 16> const data{};

    std::string encrypted;
    (quark_push_iterator{ int8 | sosemanuk(key, iv) / int8 | base16l, std::back_inserter(encrypted) } << std::span<uint8_t const>{ data }).finish();
    // encrypted == "fe81d2162c9a100d04895c454a77515b"
    // --8<-- [end:known]
    EXPECT_EQ(encrypted, "fe81d2162c9a100d04895c454a77515b"sv);
}

#endif
