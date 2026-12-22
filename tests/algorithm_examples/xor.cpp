/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/xor.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/xor.html), the sections are named by their ids.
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
#include "dataforge/base_xx/base16.hpp"
#include "dataforge/basic/bitwise.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, xor_encrypt)
{
    // --8<-- [start:encrypt]
    std::array<uint8_t, 3> const key = { 0x4b, 0x65, 0x79 };

    std::string encrypted;
    (quark_push_iterator{ int8 | xor_key(key) / int8 | base16l, std::back_inserter(encrypted) } << "The quick brown fox jumps over the lazy dog"sv).finish();
    // encrypted == "1f0d1c6b...6b01162c"
    // --8<-- [end:encrypt]
    EXPECT_EQ(encrypted, "1f0d1c6b140c2206126b070b2412176b03163345133e08093845163d000b6b11112e45152a1f006b01162c"sv);
}

TEST(AlgorithmExamples, xor_decrypt)
{
    // --8<-- [start:decrypt]
    std::array<uint8_t, 3> const key = { 0x4b, 0x65, 0x79 };
    std::array<uint8_t, 43> const data = {
        0x1f, 0x0d, 0x1c, 0x6b, 0x14, 0x0c, 0x22, 0x06, 0x12, 0x6b, 0x07, 0x0b, 0x24, 0x12, 0x17, 0x6b,
        0x03, 0x16, 0x33, 0x45, 0x13, 0x3e, 0x08, 0x09, 0x38, 0x45, 0x16, 0x3d, 0x00, 0x0b, 0x6b, 0x11,
        0x11, 0x2e, 0x45, 0x15, 0x2a, 0x1f, 0x00, 0x6b, 0x01, 0x16, 0x2c
    };

    std::string text;
    (quark_push_iterator{ int8 / xor_key(key) | int8, std::back_inserter(text) } << std::span<uint8_t const>{ data }).finish();
    // text == "The quick brown fox jumps over the lazy dog"
    // --8<-- [end:decrypt]
    EXPECT_EQ(text, "The quick brown fox jumps over the lazy dog"sv);
}

TEST(AlgorithmExamples, xor_findkey)
{
    // --8<-- [start:findkey]
    std::array<uint8_t, 9> const data = { 0x1f, 0x0d, 0x1c, 0x6b, 0x14, 0x0c, 0x22, 0x06, 0x12 };

    std::string key;
    (quark_push_iterator{ int8 | xor_key("The quick"sv) / int8, std::back_inserter(key) } << std::span<uint8_t const>{ data }).finish();
    // key == "KeyKeyKey"
    // --8<-- [end:findkey]
    EXPECT_EQ(key, "KeyKeyKey"sv);
}

TEST(AlgorithmExamples, xor_null)
{
    // --8<-- [start:null]
    std::array<uint8_t, 2> const key = { 0x5a, 0xa5 };
    std::array<uint8_t, 16> const data = { 0x4d, 0x5a, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0xff, 0xff, 0x00, 0x00 };

    std::string encrypted;
    (quark_push_iterator{ int8 | xor_key(key, xor_scheme::standard, true) / int8 | base16l, std::back_inserter(encrypted) } << std::span<uint8_t const>{ data }).finish();
    // encrypted == "17ffca00590000005e000000a55a0000"
    // --8<-- [end:null]
    EXPECT_EQ(encrypted, "17ffca00590000005e000000a55a0000"sv);
}

TEST(AlgorithmExamples, xor_differential)
{
    // --8<-- [start:differential]
    std::array<uint8_t, 3> const key = { 0x4b, 0x65, 0x79 };

    std::string encrypted;
    (quark_push_iterator{ int8 | xor_key(key, xor_scheme::output_differential) / int8 | base16l, std::back_inserter(encrypted) } << "The quick brown fox jumps over the lazy dog"sv).finish();
    // encrypted == "1f0d1c3f...352e6452"
    // --8<-- [end:differential]
    EXPECT_EQ(encrypted, "1f0d1c3f7c69561f02767d70190a1e396c71414c1b34216b47010431647611101e743072154a0b352e6452"sv);
}

#endif
