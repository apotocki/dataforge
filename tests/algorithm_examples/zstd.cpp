/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/zstd.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/zstd.html), the sections are named by their ids.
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
#include "dataforge/compression/zstd.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, zstd_compress)
{
    // --8<-- [start:compress]
    std::string hex;
    (quark_push_iterator{ int8 | zstd(3, true) / int8 | base16u, std::back_inserter(hex) } << "Hello Hello Hello Hello!"sv).finish();
    // hex == "28B52FFD04586D00003848656C6C6F20210100994B11B12AE86F"
    // --8<-- [end:compress]
    EXPECT_EQ(hex, "28B52FFD04586D00003848656C6C6F20210100994B11B12AE86F"sv);
}

TEST(AlgorithmExamples, zstd_nocheck)
{
    // --8<-- [start:nocheck]
    std::string hex;
    (quark_push_iterator{ int8 | zstd() / int8 | base16u, std::back_inserter(hex) } << "Hello Hello Hello Hello!"sv).finish();
    // hex == "28B52FFD00586D00003848656C6C6F20210100994B11"
    // --8<-- [end:nocheck]
    EXPECT_EQ(hex, "28B52FFD00586D00003848656C6C6F20210100994B11"sv);
}

TEST(AlgorithmExamples, zstd_decompress)
{
    // --8<-- [start:decompress]
    const unsigned char data[] = {
        0x28, 0xB5, 0x2F, 0xFD, 0x04, 0x58, 0x6D, 0x00, 0x00, 0x38, 0x48, 0x65, 0x6C, 0x6C, 0x6F, 0x20,
        0x21, 0x01, 0x00, 0x99, 0x4B, 0x11, 0xB1, 0x2A, 0xE8, 0x6F };

    std::string text;
    (quark_push_iterator{ zstd() | int8, std::back_inserter(text) } << std::span{ data }).finish();
    // text == "Hello Hello Hello Hello!"
    // --8<-- [end:decompress]
    EXPECT_EQ(text, "Hello Hello Hello Hello!"sv);
}

TEST(AlgorithmExamples, zstd_frames)
{
    // --8<-- [start:frames]
    const unsigned char data[] = {
        0x28, 0xB5, 0x2F, 0xFD, 0x04, 0x58, 0x31, 0x00, 0x00, 0x48, 0x65, 0x6C, 0x6C, 0x6F, 0x20, 0xCB,
        0x1F, 0x1B, 0xD7, 0x28, 0xB5, 0x2F, 0xFD, 0x04, 0x58, 0x31, 0x00, 0x00, 0x57, 0x6F, 0x72, 0x6C,
        0x64, 0x21, 0x9D, 0x86, 0x47, 0x14 };

    std::string text;
    (quark_push_iterator{ zstd() | int8, std::back_inserter(text) } << std::span{ data }).finish();
    // text == "Hello World!"
    // --8<-- [end:frames]
    EXPECT_EQ(text, "Hello World!"sv);
}

#endif
