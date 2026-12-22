/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/lz4.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/lz4.html), the sections are named by their ids.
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
#include "dataforge/compression/lz4.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, lz4_compress)
{
    // --8<-- [start:compress]
    std::string hex;
    (quark_push_iterator{ int8 | lz4() / int8 | base16u, std::back_inserter(hex) } << "Hello Hello Hello Hello!"sv).finish();
    // hex == "04224D184040C00F0000006948656C6C6F20060050656C6C6F2100000000"
    // --8<-- [end:compress]
    EXPECT_EQ(hex, "04224D184040C00F0000006948656C6C6F20060050656C6C6F2100000000"sv);
}

TEST(AlgorithmExamples, lz4_decompress)
{
    // --8<-- [start:decompress]
    const unsigned char data[] = {
        0x04, 0x22, 0x4D, 0x18, 0x40, 0x40, 0xC0, 0x0F, 0x00, 0x00, 0x00, 0x69, 0x48, 0x65, 0x6C, 0x6C,
        0x6F, 0x20, 0x06, 0x00, 0x50, 0x65, 0x6C, 0x6C, 0x6F, 0x21, 0x00, 0x00, 0x00, 0x00 };

    std::string text;
    (quark_push_iterator{ lz4() | int8, std::back_inserter(text) } << std::span{ data }).finish();
    // text == "Hello Hello Hello Hello!"
    // --8<-- [end:decompress]
    EXPECT_EQ(text, "Hello Hello Hello Hello!"sv);
}

TEST(AlgorithmExamples, lz4_frames)
{
    // --8<-- [start:frames]
    const unsigned char data[] = {
        0x04, 0x22, 0x4D, 0x18, 0x40, 0x40, 0xC0, 0x06, 0x00, 0x00, 0x80, 0x48, 0x65, 0x6C, 0x6C, 0x6F,
        0x20, 0x00, 0x00, 0x00, 0x00, 0x04, 0x22, 0x4D, 0x18, 0x40, 0x40, 0xC0, 0x06, 0x00, 0x00, 0x80,
        0x57, 0x6F, 0x72, 0x6C, 0x64, 0x21, 0x00, 0x00, 0x00, 0x00 };

    std::string text;
    (quark_push_iterator{ lz4() | int8, std::back_inserter(text) } << std::span{ data }).finish();
    // text == "Hello World!"
    // --8<-- [end:frames]
    EXPECT_EQ(text, "Hello World!"sv);
}

#endif
