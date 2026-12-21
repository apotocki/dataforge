/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/adler32.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/adler32.html), the sections are named by their ids.
#include <gtest/gtest.h>

#include "../test_common.hpp"

#if DATAFORGE_TEST_FULL_SUITE

// --8<-- [start:includes]
#include <cstdint>
#include <string_view>

#include "dataforge/quark_push_iterator.hpp"
#include "dataforge/checksum/adler32.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, adler32_text)
{
    // --8<-- [start:text]
    uint32_t sum;
    (quark_push_iterator{ int8 | adler32, &sum } << "Wikipedia"sv).finish();
    // sum == 0x11E60398
    // --8<-- [end:text]
    EXPECT_EQ(sum, 0x11E60398u);
}

TEST(AlgorithmExamples, adler32_part)
{
    // --8<-- [start:part]
    std::string_view file = "Hello, Wikipedia!"sv;

    uint32_t sum;
    quark_push_iterator it{ int8 | adler32, &sum };
    it << file.substr(7, 9);   // the selection: offset 7, size 9 - "Wikipedia"
    it.finish();               // the checksum is written here
    // sum == 0x11E60398
    // --8<-- [end:part]
    EXPECT_EQ(sum, 0x11E60398u);
}

TEST(AlgorithmExamples, adler32_empty)
{
    // --8<-- [start:empty]
    uint32_t sum;
    quark_push_iterator{ int8 | adler32, &sum }.finish();
    // sum == 0x00000001: the start value (A = 1, B = 0)
    // --8<-- [end:empty]
    EXPECT_EQ(sum, 0x00000001u);
}

#endif
