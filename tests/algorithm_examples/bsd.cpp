/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/bsd.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/bsd.html), the sections are named by their ids.
#include <gtest/gtest.h>

#include "../test_common.hpp"

#if DATAFORGE_TEST_FULL_SUITE

// --8<-- [start:includes]
#include <cstdint>
#include <string_view>

#include "dataforge/quark_push_iterator.hpp"
#include "dataforge/checksum/bsd.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, bsd_text)
{
    // --8<-- [start:text]
    uint16_t sum;
    (quark_push_iterator{ int8 | bsd_checksum, &sum } << "Wikipedia"sv).finish();
    // sum == 0x3DC8: 15816, as the sum command prints it
    // --8<-- [end:text]
    EXPECT_EQ(sum, 0x3DC8u);
}

TEST(AlgorithmExamples, bsd_part)
{
    // --8<-- [start:part]
    std::string_view file = "Hello, Wikipedia!"sv;

    uint16_t sum;
    quark_push_iterator it{ int8 | bsd_checksum, &sum };
    it << file.substr(7, 9);   // the selection: offset 7, size 9 - "Wikipedia"
    it.finish();               // the checksum is written here
    // sum == 0x3DC8
    // --8<-- [end:part]
    EXPECT_EQ(sum, 0x3DC8u);
}

TEST(AlgorithmExamples, bsd_order)
{
    // --8<-- [start:order]
    uint16_t ab, ba;
    (quark_push_iterator{ int8 | bsd_checksum, &ab } << "ab"sv).finish();
    (quark_push_iterator{ int8 | bsd_checksum, &ba } << "ba"sv).finish();
    // ab == 0x8092, ba == 0x0092: the same bytes in another order give another checksum
    // --8<-- [end:order]
    EXPECT_EQ(ab, 0x8092u);
    EXPECT_EQ(ba, 0x0092u);
}

TEST(AlgorithmExamples, bsd_empty)
{
    // --8<-- [start:empty]
    uint16_t sum;
    quark_push_iterator{ int8 | bsd_checksum, &sum }.finish();
    // sum == 0x0000: the start value
    // --8<-- [end:empty]
    EXPECT_EQ(sum, 0x0000u);
}

#endif
