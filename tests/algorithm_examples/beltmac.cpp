/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/beltmac.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/beltmac.html), the sections are named by their ids.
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
#include "dataforge/ciphers/belt.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, beltmac_stb)
{
    // --8<-- [start:stb]
    std::array<uint8_t, 32> const key = {
        0xe9, 0xde, 0xe7, 0x2c, 0x8f, 0x0c, 0x0f, 0xa6, 0x2d, 0xdb, 0x49, 0xf4, 0x6f, 0x73, 0x96, 0x47,
        0x06, 0x07, 0x53, 0x16, 0xed, 0x24, 0x7a, 0x37, 0x39, 0xcb, 0xa3, 0x83, 0x03, 0xa9, 0x8b, 0xf6
    };
    std::array<uint8_t, 13> const data = { 0xb1, 0x94, 0xba, 0xc8, 0x0a, 0x08, 0xf5, 0x3b, 0x36, 0x6d, 0x00, 0x8e, 0x58 };

    std::string tag;
    (quark_push_iterator{ int8 | belt_mac(key) | base16u, std::back_inserter(tag) } << std::span{ data }).finish();
    // tag == "7260DA60138F96C9": STB 34.101.31-2020, A.17
    // --8<-- [end:stb]
    EXPECT_EQ(tag, "7260DA60138F96C9"sv);
}

TEST(AlgorithmExamples, beltmac_full)
{
    // --8<-- [start:full]
    std::array<uint8_t, 32> const key = {
        0xe9, 0xde, 0xe7, 0x2c, 0x8f, 0x0c, 0x0f, 0xa6, 0x2d, 0xdb, 0x49, 0xf4, 0x6f, 0x73, 0x96, 0x47,
        0x06, 0x07, 0x53, 0x16, 0xed, 0x24, 0x7a, 0x37, 0x39, 0xcb, 0xa3, 0x83, 0x03, 0xa9, 0x8b, 0xf6
    };
    std::array<uint8_t, 48> const data = {
        0xb1, 0x94, 0xba, 0xc8, 0x0a, 0x08, 0xf5, 0x3b, 0x36, 0x6d, 0x00, 0x8e, 0x58, 0x4a, 0x5d, 0xe4,
        0x85, 0x04, 0xfa, 0x9d, 0x1b, 0xb6, 0xc7, 0xac, 0x25, 0x2e, 0x72, 0xc2, 0x02, 0xfd, 0xce, 0x0d,
        0x5b, 0xe3, 0xd6, 0x12, 0x17, 0xb9, 0x61, 0x81, 0xfe, 0x67, 0x86, 0xad, 0x71, 0x6b, 0x89, 0x0b
    };

    std::string tag;
    (quark_push_iterator{ int8 | belt_mac(key) | base16u, std::back_inserter(tag) } << std::span{ data }).finish();
    // tag == "2DAB59771B4B16D0": A.17, a full last block
    // --8<-- [end:full]
    EXPECT_EQ(tag, "2DAB59771B4B16D0"sv);
}

TEST(AlgorithmExamples, beltmac_part)
{
    // --8<-- [start:part]
    std::array<uint8_t, 32> const key = {
        0xe9, 0xde, 0xe7, 0x2c, 0x8f, 0x0c, 0x0f, 0xa6, 0x2d, 0xdb, 0x49, 0xf4, 0x6f, 0x73, 0x96, 0x47,
        0x06, 0x07, 0x53, 0x16, 0xed, 0x24, 0x7a, 0x37, 0x39, 0xcb, 0xa3, 0x83, 0x03, 0xa9, 0x8b, 0xf6
    };
    std::array<uint8_t, 15> const file = { 0xff, 0xb1, 0x94, 0xba, 0xc8, 0x0a, 0x08, 0xf5, 0x3b, 0x36, 0x6d, 0x00, 0x8e, 0x58, 0xff };

    std::string tag;
    quark_push_iterator it{ int8 | belt_mac(key) | base16u, std::back_inserter(tag) };
    it << std::span{ file }.subspan(1, 13); // the selection: offset 1, size 13
    it.finish();                             // the tag is written here
    // tag == "7260DA60138F96C9"
    // --8<-- [end:part]
    EXPECT_EQ(tag, "7260DA60138F96C9"sv);
}

TEST(AlgorithmExamples, beltmac_key128)
{
    // --8<-- [start:key128]
    std::array<uint8_t, 16> const key = { 0xe9, 0xde, 0xe7, 0x2c, 0x8f, 0x0c, 0x0f, 0xa6, 0x2d, 0xdb, 0x49, 0xf4, 0x6f, 0x73, 0x96, 0x47 };
    std::array<uint8_t, 13> const data = { 0xb1, 0x94, 0xba, 0xc8, 0x0a, 0x08, 0xf5, 0x3b, 0x36, 0x6d, 0x00, 0x8e, 0x58 };

    std::string tag;
    (quark_push_iterator{ int8 | belt_mac(key) | base16u, std::back_inserter(tag) } << std::span{ data }).finish();
    // tag == "9FB99B1394089EE7": a 128-bit key, taken twice
    // --8<-- [end:key128]
    EXPECT_EQ(tag, "9FB99B1394089EE7"sv);
}

TEST(AlgorithmExamples, beltmac_empty)
{
    // --8<-- [start:empty]
    std::array<uint8_t, 32> const key = {
        0xe9, 0xde, 0xe7, 0x2c, 0x8f, 0x0c, 0x0f, 0xa6, 0x2d, 0xdb, 0x49, 0xf4, 0x6f, 0x73, 0x96, 0x47,
        0x06, 0x07, 0x53, 0x16, 0xed, 0x24, 0x7a, 0x37, 0x39, 0xcb, 0xa3, 0x83, 0x03, 0xa9, 0x8b, 0xf6
    };

    std::string tag;
    quark_push_iterator{ int8 | belt_mac(key) | base16u, std::back_inserter(tag) }.finish();
    // tag == "A94332E971FE5B82": the empty message, one padded block
    // --8<-- [end:empty]
    EXPECT_EQ(tag, "A94332E971FE5B82"sv);
}

#endif
