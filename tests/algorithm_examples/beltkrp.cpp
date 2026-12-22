/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/beltkrp.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/beltkrp.html), the sections are named by their ids.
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
#include <vector>

#include "dataforge/quark_push_iterator.hpp"
#include "dataforge/ciphers/belt.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, beltkrp_stb)
{
    // --8<-- [start:stb]
    std::array<uint8_t, 32> const key = {
        0xe9, 0xde, 0xe7, 0x2c, 0x8f, 0x0c, 0x0f, 0xa6, 0x2d, 0xdb, 0x49, 0xf4, 0x6f, 0x73, 0x96, 0x47,
        0x06, 0x07, 0x53, 0x16, 0xed, 0x24, 0x7a, 0x37, 0x39, 0xcb, 0xa3, 0x83, 0x03, 0xa9, 0x8b, 0xf6
    };
    std::array<uint8_t, 12> const level = { 0x01 };
    std::array<uint8_t, 16> const header = {
        0x5b, 0xe3, 0xd6, 0x12, 0x17, 0xb9, 0x61, 0x81, 0xfe, 0x67, 0x86, 0xad, 0x71, 0x6b, 0x89, 0x0b
    };

    std::vector<unsigned char> const derived = belt_krp(key, 32, level, header);
    std::string text;
    (quark_push_iterator{ int8 | base16u, std::back_inserter(text) } << derived).finish();
    // text == "76E166E6...45C48F77": table A.28
    // --8<-- [end:stb]
    EXPECT_EQ(text, "76E166E6AB21256B6739397B672B879614B81CF05955FC3AB09343A745C48F77"sv);
}

TEST(AlgorithmExamples, beltkrp_key128)
{
    // --8<-- [start:key128]
    std::array<uint8_t, 32> const key = {
        0xe9, 0xde, 0xe7, 0x2c, 0x8f, 0x0c, 0x0f, 0xa6, 0x2d, 0xdb, 0x49, 0xf4, 0x6f, 0x73, 0x96, 0x47,
        0x06, 0x07, 0x53, 0x16, 0xed, 0x24, 0x7a, 0x37, 0x39, 0xcb, 0xa3, 0x83, 0x03, 0xa9, 0x8b, 0xf6
    };
    std::array<uint8_t, 12> const level = { 0x01 };
    std::array<uint8_t, 16> const header = {
        0x5b, 0xe3, 0xd6, 0x12, 0x17, 0xb9, 0x61, 0x81, 0xfe, 0x67, 0x86, 0xad, 0x71, 0x6b, 0x89, 0x0b
    };

    std::vector<unsigned char> const derived = belt_krp(key, 16, level, header);
    std::string text;
    (quark_push_iterator{ int8 | base16u, std::back_inserter(text) } << derived).finish();
    // text == "6BBBC233...D52C0541": a new key of 16 bytes
    // --8<-- [end:key128]
    EXPECT_EQ(text, "6BBBC2336670D31AB83DAA90D52C0541"sv);
}

TEST(AlgorithmExamples, beltkrp_part)
{
    // --8<-- [start:part]
    std::array<uint8_t, 36> const file = {
        0x4b, 0x45, 0x59, 0x3d, 0xe9, 0xde, 0xe7, 0x2c, 0x8f, 0x0c, 0x0f, 0xa6, 0x2d, 0xdb, 0x49, 0xf4,
        0x6f, 0x73, 0x96, 0x47, 0x06, 0x07, 0x53, 0x16, 0xed, 0x24, 0x7a, 0x37, 0x39, 0xcb, 0xa3, 0x83,
        0x03, 0xa9, 0x8b, 0xf6
    };
    std::array<uint8_t, 12> const level = { 0x01 };
    std::array<uint8_t, 16> const header = {
        0x5b, 0xe3, 0xd6, 0x12, 0x17, 0xb9, 0x61, 0x81, 0xfe, 0x67, 0x86, 0xad, 0x71, 0x6b, 0x89, 0x0b
    };

    std::vector<unsigned char> const derived = belt_krp(std::span{ file }.subspan(4, 32), 32, level, header);
    std::string text;
    (quark_push_iterator{ int8 | base16u, std::back_inserter(text) } << derived).finish();
    // text == "76E166E6...45C48F77": the selection: offset 4, size 32
    // --8<-- [end:part]
    EXPECT_EQ(text, "76E166E6AB21256B6739397B672B879614B81CF05955FC3AB09343A745C48F77"sv);
}

TEST(AlgorithmExamples, beltkrp_next)
{
    // --8<-- [start:next]
    std::array<uint8_t, 32> const key = {
        0x76, 0xe1, 0x66, 0xe6, 0xab, 0x21, 0x25, 0x6b, 0x67, 0x39, 0x39, 0x7b, 0x67, 0x2b, 0x87, 0x96,
        0x14, 0xb8, 0x1c, 0xf0, 0x59, 0x55, 0xfc, 0x3a, 0xb0, 0x93, 0x43, 0xa7, 0x45, 0xc4, 0x8f, 0x77
    };
    std::array<uint8_t, 12> const level = { 0x02 };
    std::array<uint8_t, 16> const header = {
        0x5b, 0xe3, 0xd6, 0x12, 0x17, 0xb9, 0x61, 0x81, 0xfe, 0x67, 0x86, 0xad, 0x71, 0x6b, 0x89, 0x0b
    };

    std::vector<unsigned char> const derived = belt_krp(key, 32, level, header);
    std::string text;
    (quark_push_iterator{ int8 | base16u, std::back_inserter(text) } << derived).finish();
    // text == "DF3ED8F1...C8D7124E": the first result renewed
    // --8<-- [end:next]
    EXPECT_EQ(text, "DF3ED8F19F897023BA4D97E392161DB14A9DEC460C86090639C90907C8D7124E"sv);
}

TEST(AlgorithmExamples, beltkrp_header)
{
    // --8<-- [start:header]
    std::array<uint8_t, 32> const key = {
        0xe9, 0xde, 0xe7, 0x2c, 0x8f, 0x0c, 0x0f, 0xa6, 0x2d, 0xdb, 0x49, 0xf4, 0x6f, 0x73, 0x96, 0x47,
        0x06, 0x07, 0x53, 0x16, 0xed, 0x24, 0x7a, 0x37, 0x39, 0xcb, 0xa3, 0x83, 0x03, 0xa9, 0x8b, 0xf6
    };
    std::array<uint8_t, 12> const level = { 0x01 };
    std::array<uint8_t, 16> const header = { 'm', 'a', 'i', 'l' };  // the rest zeros

    std::vector<unsigned char> const derived = belt_krp(key, 32, level, header);
    std::string text;
    (quark_push_iterator{ int8 | base16u, std::back_inserter(text) } << derived).finish();
    // text == "9DF5A2CE...3541F728": the key for "mail"
    // --8<-- [end:header]
    EXPECT_EQ(text, "9DF5A2CE8C0E7E93C861BE35FC84FEE8C4A97336CE712882E1007D9A3541F728"sv);
}

TEST(AlgorithmExamples, beltkrp_short)
{
    // --8<-- [start:short]
    std::array<uint8_t, 16> const key = {
        0xe9, 0xde, 0xe7, 0x2c, 0x8f, 0x0c, 0x0f, 0xa6, 0x2d, 0xdb, 0x49, 0xf4, 0x6f, 0x73, 0x96, 0x47
    };
    std::array<uint8_t, 12> const level = { 0x01 };
    std::array<uint8_t, 16> const header = {
        0x5b, 0xe3, 0xd6, 0x12, 0x17, 0xb9, 0x61, 0x81, 0xfe, 0x67, 0x86, 0xad, 0x71, 0x6b, 0x89, 0x0b
    };

    std::vector<unsigned char> const derived = belt_krp(key, 16, level, header);
    std::string text;
    (quark_push_iterator{ int8 | base16u, std::back_inserter(text) } << derived).finish();
    // text == "D67F7A00...8646D27A": a key of 16 bytes gives one of 16
    // --8<-- [end:short]
    EXPECT_EQ(text, "D67F7A00AD71AE2944DEB53C8646D27A"sv);
}

#endif
