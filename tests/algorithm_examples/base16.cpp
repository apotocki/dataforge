/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/base16.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/base16.html), the sections are named by their ids.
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
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, base16_text)
{
    // --8<-- [start:text]
    std::string text;
    (quark_push_iterator{ int8 | base16u, std::back_inserter(text) } << "foobar"sv).finish();
    // text == "666F6F626172": a test vector of RFC 4648
    // --8<-- [end:text]
    EXPECT_EQ(text, "666F6F626172"sv);
}

TEST(AlgorithmExamples, base16_lower)
{
    // --8<-- [start:lower]
    std::string text;
    (quark_push_iterator{ int8 | base16l, std::back_inserter(text) } << "foobar"sv).finish();
    // text == "666f6f626172": as Python's b"foobar".hex()
    // --8<-- [end:lower]
    EXPECT_EQ(text, "666f6f626172"sv);
}

TEST(AlgorithmExamples, base16_binary)
{
    // --8<-- [start:binary]
    std::array<uint8_t, 12> const png = { 0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d };

    std::string text;
    (quark_push_iterator{ int8 | base16u, std::back_inserter(text) } << std::span{ png }.first(8)).finish();
    // text == "89504E470D0A1A0A": the signature of a PNG file
    // --8<-- [end:binary]
    EXPECT_EQ(text, "89504E470D0A1A0A"sv);
}

TEST(AlgorithmExamples, base16_decode)
{
    // --8<-- [start:decode]
    std::string text;
    (quark_push_iterator{ base16u | int8, std::back_inserter(text) } << "666F6F626172"sv).finish();
    // text == "foobar"
    // --8<-- [end:decode]
    EXPECT_EQ(text, "foobar"sv);
}

TEST(AlgorithmExamples, base16_digest)
{
    // --8<-- [start:digest]
    std::string_view text = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"sv;

    std::vector<uint8_t> hash;
    (quark_push_iterator{ base16u | int8, std::back_inserter(hash) } << text).finish();

    std::string shown;   // the bytes in hex again
    (quark_push_iterator{ int8 | base16u, std::back_inserter(shown) } << hash).finish();
    // hash: 32 bytes; shown == "BA7816BF...F20015AD"
    // --8<-- [end:digest]
    EXPECT_EQ(shown, "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD"sv);
}

TEST(AlgorithmExamples, base16_part)
{
    // --8<-- [start:part]
    std::string_view file = "id=C0FFEE;"sv;

    std::vector<uint8_t> id;
    (quark_push_iterator{ base16u | int8, std::back_inserter(id) } << file.substr(3, 6)).finish();
    // id: the 3 bytes C0 FF EE; the ';' would throw

    std::string shown;   // the bytes in hex again
    (quark_push_iterator{ int8 | base16u, std::back_inserter(shown) } << id).finish();
    // shown == "C0FFEE"
    // --8<-- [end:part]
    EXPECT_EQ(shown, "C0FFEE"sv);
}

#endif
