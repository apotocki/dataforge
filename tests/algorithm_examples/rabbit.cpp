/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/rabbit.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/rabbit.html), the sections are named by their ids.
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
#include "dataforge/ciphers/rabbit.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, rabbit_encrypt)
{
    // --8<-- [start:encrypt]
    std::array<uint8_t, 16> const key = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    std::array<uint8_t, 8> const iv = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7 };

    std::string encrypted;
    (quark_push_iterator{ int8 | rabbit(key, iv) / int8 | base16l, std::back_inserter(encrypted) } << "The quick brown fox jumps over the lazy dog"sv).finish();
    // encrypted == "078c638a...8c2b7a03"
    // --8<-- [end:encrypt]
    EXPECT_EQ(encrypted, "078c638ade03c91d4e3c55f269e0c78c87c9052c67e3cbf4ec00846f79a7476e7f10564439b02b8c2b7a03"sv);
}

TEST(AlgorithmExamples, rabbit_decrypt)
{
    // --8<-- [start:decrypt]
    std::array<uint8_t, 16> const key = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    std::array<uint8_t, 8> const iv = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7 };
    std::array<uint8_t, 43> const data = {
        0x07, 0x8c, 0x63, 0x8a, 0xde, 0x03, 0xc9, 0x1d, 0x4e, 0x3c, 0x55, 0xf2, 0x69, 0xe0, 0xc7, 0x8c,
        0x87, 0xc9, 0x05, 0x2c, 0x67, 0xe3, 0xcb, 0xf4, 0xec, 0x00, 0x84, 0x6f, 0x79, 0xa7, 0x47, 0x6e,
        0x7f, 0x10, 0x56, 0x44, 0x39, 0xb0, 0x2b, 0x8c, 0x2b, 0x7a, 0x03
    };

    std::string text;
    (quark_push_iterator{ int8 / rabbit(key, iv) | int8, std::back_inserter(text) } << std::span<uint8_t const>{ data }).finish();
    // text == "The quick brown fox jumps over the lazy dog"
    // --8<-- [end:decrypt]
    EXPECT_EQ(text, "The quick brown fox jumps over the lazy dog"sv);
}

TEST(AlgorithmExamples, rabbit_known)
{
    // --8<-- [start:known]
    std::array<uint8_t, 16> const key{};
    std::array<uint8_t, 16> const data{};

    std::string encrypted;
    (quark_push_iterator{ int8 | rabbit(key) / int8 | base16l, std::back_inserter(encrypted) } << std::span<uint8_t const>{ data }).finish();
    // encrypted == "02f74a1c26456bf5ecd6a536f05457b1"
    // --8<-- [end:known]
    EXPECT_EQ(encrypted, "02f74a1c26456bf5ecd6a536f05457b1"sv);
}

#endif
