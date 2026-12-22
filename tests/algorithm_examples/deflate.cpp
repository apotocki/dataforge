/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/deflate.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/deflate.html), the sections are named by their ids.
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
#include "dataforge/compression/deflate.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, deflate_deflate)
{
    // --8<-- [start:deflate]
    std::string hex;
    (quark_push_iterator{ int8 | deflated() / int8 | base16u, std::back_inserter(hex) } << "Hello Hello Hello Hello!"sv).finish();
    // hex == "F348CDC9C957F040271501"
    // --8<-- [end:deflate]
    EXPECT_EQ(hex, "F348CDC9C957F040271501"sv);
}

TEST(AlgorithmExamples, deflate_inflate)
{
    // --8<-- [start:inflate]
    const unsigned char data[] = {
        0xF3, 0x48, 0xCD, 0xC9, 0xC9, 0x57, 0xF0, 0x40, 0x27, 0x15, 0x01 };

    std::string text;
    (quark_push_iterator{ int8 | inflated() / int8, std::back_inserter(text) } << std::span{ data }).finish();
    // text == "Hello Hello Hello Hello!"
    // --8<-- [end:inflate]
    EXPECT_EQ(text, "Hello Hello Hello Hello!"sv);
}

TEST(AlgorithmExamples, deflate_gzip)
{
    // --8<-- [start:gzip]
    const unsigned char data[] = {
        0x1F, 0x8B, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0xF3, 0x48, 0xCD, 0xC9, 0xC9, 0x57,
        0xF0, 0x40, 0x27, 0x15, 0x01, 0xC4, 0xE9, 0xE8, 0x1B, 0x18, 0x00, 0x00, 0x00 };

    std::string text;
    (quark_push_iterator{ int8 | inflated(true) / int8, std::back_inserter(text) } << std::span{ data }).finish();
    // text == "Hello Hello Hello Hello!"
    // --8<-- [end:gzip]
    EXPECT_EQ(text, "Hello Hello Hello Hello!"sv);
}

TEST(AlgorithmExamples, deflate_zip)
{
    // --8<-- [start:zip]
    const unsigned char data[] = {
        0x50, 0x4B, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x21, 0x5C, 0xC4, 0xE9,
        0xE8, 0x1B, 0x0B, 0x00, 0x00, 0x00, 0x18, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x61, 0x2E,
        0x74, 0x78, 0x74, 0xF3, 0x48, 0xCD, 0xC9, 0xC9, 0x57, 0xF0, 0x40, 0x27, 0x15, 0x01 };

    std::string text;
    (quark_push_iterator{ int8 | inflated() / int8, std::back_inserter(text) } << std::span{ data }.subspan(35, 11)).finish();
    // text == "Hello Hello Hello Hello!"
    // --8<-- [end:zip]
    EXPECT_EQ(text, "Hello Hello Hello Hello!"sv);
}

TEST(AlgorithmExamples, deflate_zlib)
{
    // --8<-- [start:zlib]
    const unsigned char data[] = {
        0x78, 0x9C, 0xF3, 0x48, 0xCD, 0xC9, 0xC9, 0x57, 0xF0, 0x40, 0x27, 0x15, 0x01, 0x69, 0x55, 0x08,
        0x52 };

    std::string text;
    (quark_push_iterator{ int8 | inflated() / int8, std::back_inserter(text) } << std::span{ data }.subspan(2, 11)).finish();
    // text == "Hello Hello Hello Hello!"
    // --8<-- [end:zlib]
    EXPECT_EQ(text, "Hello Hello Hello Hello!"sv);
}

#endif
