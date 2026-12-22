/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/siphash.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/siphash.html), the sections are named by their ids.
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
#include "dataforge/hashes/siphash.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, siphash_paper)
{
    // --8<-- [start:paper]
    std::array<uint8_t, 16> const key = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    std::array<uint8_t, 15> const data = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e };

    std::string tag;
    (quark_push_iterator{ int8 | siphash(key) | base16l, std::back_inserter(tag) } << std::span{ data }).finish();
    // tag == "e545be4961ca29a1": the paper, the number 0xa129ca6149be45e5 in little-endian bytes
    // --8<-- [end:paper]
    EXPECT_EQ(tag, "e545be4961ca29a1"sv);
}

TEST(AlgorithmExamples, siphash_part)
{
    // --8<-- [start:part]
    std::array<uint8_t, 16> const key = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    std::array<uint8_t, 17> const file = {
        0xff, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0xff
    };

    std::string tag;
    quark_push_iterator it{ int8 | siphash(key) | base16l, std::back_inserter(tag) };
    it << std::span{ file }.subspan(1, 15); // the selection: offset 1, size 15
    it.finish();                             // the tag is written here
    // tag == "e545be4961ca29a1"
    // --8<-- [end:part]
    EXPECT_EQ(tag, "e545be4961ca29a1"sv);
}

TEST(AlgorithmExamples, siphash_sip128)
{
    // --8<-- [start:sip128]
    std::array<uint8_t, 16> const key = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    std::array<uint8_t, 15> const data = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e };

    std::string tag;
    (quark_push_iterator{ int8 | siphash128(key) | base16l, std::back_inserter(tag) } << std::span{ data }).finish();
    // tag == "5493e999...97cfc3d9"
    // --8<-- [end:sip128]
    EXPECT_EQ(tag, "5493e99933b0a8117e08ec0f97cfc3d9"sv);
}

TEST(AlgorithmExamples, siphash_sip13)
{
    // --8<-- [start:sip13]
    std::array<uint8_t, 16> const key = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    std::array<uint8_t, 15> const data = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e };

    std::string tag;
    (quark_push_iterator{ int8 | siphash(key, 1, 3) | base16l, std::back_inserter(tag) } << std::span{ data }).finish();
    // tag == "5699512a6dd820d3": SipHash-1-3
    // --8<-- [end:sip13]
    EXPECT_EQ(tag, "5699512a6dd820d3"sv);
}

TEST(AlgorithmExamples, siphash_text)
{
    // --8<-- [start:text]
    std::string tag;
    (quark_push_iterator{ int8 | siphash("0123456789ABCDEF"sv) | base16l, std::back_inserter(tag) } << "hello"sv).finish();
    // tag == "e28c7448e974193d": the key is the 16 bytes of the text
    // --8<-- [end:text]
    EXPECT_EQ(tag, "e28c7448e974193d"sv);
}

TEST(AlgorithmExamples, siphash_empty)
{
    // --8<-- [start:empty]
    std::array<uint8_t, 16> const key = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };

    std::string tag;
    quark_push_iterator{ int8 | siphash(key) | base16l, std::back_inserter(tag) }.finish();
    // tag == "310e0edd47db6f72"
    // --8<-- [end:empty]
    EXPECT_EQ(tag, "310e0edd47db6f72"sv);
}

#endif
