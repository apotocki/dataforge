/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/zucmac.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/zucmac.html), the sections are named by their ids.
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
#include "dataforge/ciphers/zuc.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, zucmac_eia3)
{
    // --8<-- [start:eia3]
    std::array<uint8_t, 16> const key = { 0xc9, 0xe6, 0xce, 0xc4, 0x60, 0x7c, 0x72, 0xdb, 0x00, 0x0a, 0xef, 0xa8, 0x83, 0x85, 0xab, 0x0a };

    std::string tag;
    (quark_push_iterator{ int8 | eia3(key, 0xa94059da, 10, 1) | base16l, std::back_inserter(tag) }
        << "The quick brown fox jumps over the lazy dog"sv).finish();
    // tag == "7db048c7": COUNT, BEARER, DIRECTION of 3GPP's test set 2
    // --8<-- [end:eia3]
    EXPECT_EQ(tag, "7db048c7"sv);
}

TEST(AlgorithmExamples, zucmac_part)
{
    // --8<-- [start:part]
    std::array<uint8_t, 16> const key = { 0xc9, 0xe6, 0xce, 0xc4, 0x60, 0x7c, 0x72, 0xdb, 0x00, 0x0a, 0xef, 0xa8, 0x83, 0x85, 0xab, 0x0a };
    std::string_view file = "Message: The quick brown fox jumps over the lazy dog."sv;

    std::string tag;
    quark_push_iterator it{ int8 | eia3(key, 0xa94059da, 10, 1) | base16l, std::back_inserter(tag) };
    it << file.substr(9, 43);  // the selection: offset 9, size 43
    it.finish();               // the tag is written here
    // tag == "7db048c7"
    // --8<-- [end:part]
    EXPECT_EQ(tag, "7db048c7"sv);
}

TEST(AlgorithmExamples, zucmac_rawiv)
{
    // --8<-- [start:rawiv]
    std::array<uint8_t, 16> const key = { 0xc9, 0xe6, 0xce, 0xc4, 0x60, 0x7c, 0x72, 0xdb, 0x00, 0x0a, 0xef, 0xa8, 0x83, 0x85, 0xab, 0x0a };
    std::array<uint8_t, 16> const iv = { 0xa9, 0x40, 0x59, 0xda, 0x50, 0x00, 0x00, 0x00, 0x29, 0x40, 0x59, 0xda, 0x50, 0x00, 0x80, 0x00 };

    std::string tag;
    (quark_push_iterator{ int8 | zuc_mac(key, iv) | base16l, std::back_inserter(tag) }
        << "The quick brown fox jumps over the lazy dog"sv).finish();
    // tag == "7db048c7": EIA3 is ZUC-128's MAC with this IV
    // --8<-- [end:rawiv]
    EXPECT_EQ(tag, "7db048c7"sv);
}

TEST(AlgorithmExamples, zucmac_zuc256)
{
    // --8<-- [start:zuc256]
    std::array<uint8_t, 32> const key{};
    std::array<uint8_t, 25> const iv{};
    std::array<uint8_t, 50> const data{};

    std::string tag;
    (quark_push_iterator{ int8 | zuc_mac(key, iv) | base16l, std::back_inserter(tag) } << std::span{ data }).finish();
    // tag == "9b972a74": the ZUC-256 paper, 400 zero bits
    // --8<-- [end:zuc256]
    EXPECT_EQ(tag, "9b972a74"sv);
}

TEST(AlgorithmExamples, zucmac_zuc256tag16)
{
    // --8<-- [start:zuc256tag16]
    std::array<uint8_t, 32> const key{};
    std::array<uint8_t, 25> const iv{};
    std::array<uint8_t, 50> const data{};

    std::string tag;
    (quark_push_iterator{ int8 | zuc_mac(key, iv, 16) | base16l, std::back_inserter(tag) } << std::span{ data }).finish();
    // tag == "d85e54bb...a1654b26": a 16-byte tag
    // --8<-- [end:zuc256tag16]
    EXPECT_EQ(tag, "d85e54bbcb9600967084c952a1654b26"sv);
}

TEST(AlgorithmExamples, zucmac_empty)
{
    // --8<-- [start:empty]
    std::array<uint8_t, 16> const key = { 0xc9, 0xe6, 0xce, 0xc4, 0x60, 0x7c, 0x72, 0xdb, 0x00, 0x0a, 0xef, 0xa8, 0x83, 0x85, 0xab, 0x0a };

    std::string tag;
    quark_push_iterator{ int8 | eia3(key, 0xa94059da, 10, 1) | base16l, std::back_inserter(tag) }.finish();
    // tag == "737b3d84"
    // --8<-- [end:empty]
    EXPECT_EQ(tag, "737b3d84"sv);
}

#endif
