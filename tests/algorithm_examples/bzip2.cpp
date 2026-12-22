/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/bzip2.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/bzip2.html), the sections are named by their ids.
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
#include "dataforge/compression/bzip2.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, bzip2_compress)
{
    // --8<-- [start:compress]
    std::string hex;
    (quark_push_iterator{ int8 | bzip2() / int8 | base16u, std::back_inserter(hex) } << "Hello Hello Hello Hello!"sv).finish();
    // hex == "425A6839314159265359D02BF12D0000021500600000400204A00030C002A81A4332B4E20F177245..."
    // --8<-- [end:compress]
    EXPECT_EQ(hex, "425A6839314159265359D02BF12D0000021500600000400204A00030C002A81A4332B4E20F177245385090D02BF12D"sv);
}

TEST(AlgorithmExamples, bzip2_decompress)
{
    // --8<-- [start:decompress]
    const unsigned char data[] = {
        0x42, 0x5A, 0x68, 0x39, 0x31, 0x41, 0x59, 0x26, 0x53, 0x59, 0xD0, 0x2B, 0xF1, 0x2D, 0x00, 0x00,
        0x02, 0x15, 0x00, 0x60, 0x00, 0x00, 0x40, 0x02, 0x04, 0xA0, 0x00, 0x30, 0xC0, 0x02, 0xA8, 0x1A,
        0x43, 0x32, 0xB4, 0xE2, 0x0F, 0x17, 0x72, 0x45, 0x38, 0x50, 0x90, 0xD0, 0x2B, 0xF1, 0x2D };

    std::string text;
    (quark_push_iterator{ bzip2() | int8, std::back_inserter(text) } << std::span{ data }).finish();
    // text == "Hello Hello Hello Hello!"
    // --8<-- [end:decompress]
    EXPECT_EQ(text, "Hello Hello Hello Hello!"sv);
}

TEST(AlgorithmExamples, bzip2_block)
{
    // --8<-- [start:block]
    std::string hex;
    (quark_push_iterator{ int8 | bzip2(65536, 1) / int8 | base16u, std::back_inserter(hex) } << "Hello Hello Hello Hello!"sv).finish();
    // hex == "425A6831314159265359D02BF12D0000021500600000400204A00030C002A81A4332B4E20F177245..."
    // --8<-- [end:block]
    EXPECT_EQ(hex, "425A6831314159265359D02BF12D0000021500600000400204A00030C002A81A4332B4E20F177245385090D02BF12D"sv);
}

#endif
