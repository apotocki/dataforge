/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/lzma.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/lzma.html), the sections are named by their ids.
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
#include "dataforge/compression/lzma.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, lzma_compress)
{
    // --8<-- [start:compress]
    std::string hex;
    (quark_push_iterator{ int8 | lzma2(9 | LZMA_PRESET_EXTREME) / int8 | base16u, std::back_inserter(hex) } << "Hello Hello Hello Hello!"sv).finish();
    // hex == "FD377A585A000004E6D6B446020021011C00000010CF58CCE00017000C5D00241949986F1052FC5D..."
    // --8<-- [end:compress]
    EXPECT_EQ(hex, "FD377A585A000004E6D6B446020021011C00000010CF58CCE00017000C5D00241949986F1052FC5D7F7C0000F1E33707FF96CB8B00012818D783B76E1FB6F37D010000000004595A"sv);
}

TEST(AlgorithmExamples, lzma_xz)
{
    // --8<-- [start:xz]
    const unsigned char data[] = {
        0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00, 0x00, 0x04, 0xE6, 0xD6, 0xB4, 0x46, 0x02, 0x00, 0x21, 0x01,
        0x1C, 0x00, 0x00, 0x00, 0x10, 0xCF, 0x58, 0xCC, 0xE0, 0x00, 0x17, 0x00, 0x0C, 0x5D, 0x00, 0x24,
        0x19, 0x49, 0x98, 0x6F, 0x10, 0x52, 0xFC, 0x5D, 0x7F, 0x7C, 0x00, 0x00, 0xF1, 0xE3, 0x37, 0x07,
        0xFF, 0x96, 0xCB, 0x8B, 0x00, 0x01, 0x28, 0x18, 0xD7, 0x83, 0xB7, 0x6E, 0x1F, 0xB6, 0xF3, 0x7D,
        0x01, 0x00, 0x00, 0x00, 0x00, 0x04, 0x59, 0x5A };

    std::string text;
    (quark_push_iterator{ lzma2() | int8, std::back_inserter(text) } << std::span{ data }).finish();
    // text == "Hello Hello Hello Hello!"
    // --8<-- [end:xz]
    EXPECT_EQ(text, "Hello Hello Hello Hello!"sv);
}

TEST(AlgorithmExamples, lzma_lzma)
{
    // --8<-- [start:lzma]
    const unsigned char data[] = {
        0x5D, 0x00, 0x00, 0x00, 0x04, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x24, 0x19,
        0x49, 0x98, 0x6F, 0x10, 0x52, 0xFC, 0x5E, 0x07, 0x5A, 0x07, 0xFF, 0xFF, 0xC0, 0x1F, 0x00, 0x00 };

    std::string text;
    (quark_push_iterator{ lzma1() | int8, std::back_inserter(text) } << std::span{ data }).finish();
    // text == "Hello Hello Hello Hello!"
    // --8<-- [end:lzma]
    EXPECT_EQ(text, "Hello Hello Hello Hello!"sv);
}

#endif
