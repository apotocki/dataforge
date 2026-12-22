/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/bitwise.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/bitwise.html), the sections are named by their ids.
#include <gtest/gtest.h>

#include "../test_common.hpp"

#if DATAFORGE_TEST_FULL_SUITE

// --8<-- [start:includes]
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

TEST(AlgorithmExamples, bitwise_parity)
{
    // --8<-- [start:parity]
    const unsigned char data[] = { 0xC8, 0xE5, 0xEC, 0xEC, 0xEF };
    const unsigned char mask[] = { 0x7F };

    std::string text;
    (quark_push_iterator{ int8 | and_key(mask) / int8, std::back_inserter(text) } << std::span{ data }).finish();
    // text == "Hello"
    // --8<-- [end:parity]
    EXPECT_EQ(text, "Hello"sv);
}

TEST(AlgorithmExamples, bitwise_lower)
{
    // --8<-- [start:lower]
    std::string text;
    (quark_push_iterator{ int8 | or_key(" "sv) / int8, std::back_inserter(text) } << "Hello World"sv).finish();
    // text == "hello world"
    // --8<-- [end:lower]
    EXPECT_EQ(text, "hello world"sv);
}

TEST(AlgorithmExamples, bitwise_sub)
{
    // --8<-- [start:sub]
    const unsigned char key[] = { 1, 2, 3 };

    std::string text;
    (quark_push_iterator{ int8 | sub_key(key) / int8, std::back_inserter(text) } << "Igomq"sv).finish();
    // text == "Hello"
    // --8<-- [end:sub]
    EXPECT_EQ(text, "Hello"sv);
}

TEST(AlgorithmExamples, bitwise_invert)
{
    // --8<-- [start:invert]
    const unsigned char data[] = { 0xB7, 0x9A, 0x93, 0x93, 0x90 };

    std::string text;
    (quark_push_iterator{ int8 | not_bits() / int8, std::back_inserter(text) } << std::span{ data }).finish();
    // text == "Hello"
    // --8<-- [end:invert]
    EXPECT_EQ(text, "Hello"sv);
}

TEST(AlgorithmExamples, bitwise_rotate)
{
    // --8<-- [start:rotate]
    std::string text;
    (quark_push_iterator{ int8 | ror_bits(3) / int8, std::back_inserter(text) } << "B+cc{"sv).finish();
    // text == "Hello"
    // --8<-- [end:rotate]
    EXPECT_EQ(text, "Hello"sv);
}

TEST(AlgorithmExamples, bitwise_stream)
{
    // --8<-- [start:stream]
    const unsigned char data[] = { 0xA4, 0x32, 0xB6, 0x36, 0x37, 0x80 };

    std::string hex;
    (quark_push_iterator{ int8 | shl_bits(1, bit_scope::data) / int8 | base16u, std::back_inserter(hex) } << std::span{ data }).finish();
    // hex == "48656C6C6F00"
    // --8<-- [end:stream]
    EXPECT_EQ(hex, "48656C6C6F00"sv);
}

#endif
