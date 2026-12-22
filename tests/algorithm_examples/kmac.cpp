/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/kmac.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/kmac.html), the sections are named by their ids.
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
#include "dataforge/hashes/kmac.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, kmac_nist)
{
    // --8<-- [start:nist]
    std::array<uint8_t, 32> const key = {
        0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f,
        0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f
    };
    std::array<uint8_t, 4> const data = { 0x00, 0x01, 0x02, 0x03 };

    std::string tag;
    (quark_push_iterator{ int8 | kmac128(key, 32) | base16l, std::back_inserter(tag) } << std::span{ data }).finish();
    // tag == "e5780b0d...456ee14e": NIST, KMAC sample 1
    // --8<-- [end:nist]
    EXPECT_EQ(tag, "e5780b0d3ea6f7d3a429c5706aa43a00fadbd7d49628839e3187243f456ee14e"sv);
}

TEST(AlgorithmExamples, kmac_custom)
{
    // --8<-- [start:custom]
    std::array<uint8_t, 32> const key = {
        0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f,
        0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f
    };
    std::array<uint8_t, 4> const data = { 0x00, 0x01, 0x02, 0x03 };

    std::string tag;
    (quark_push_iterator{ int8 | kmac128(key, 32, "My Tagged Application"sv) | base16l, std::back_inserter(tag) } << std::span{ data }).finish();
    // tag == "3b1fba96...11324aa5": NIST, KMAC sample 2
    // --8<-- [end:custom]
    EXPECT_EQ(tag, "3b1fba963cd8b0b59e8c1a6d71888b7143651af8ba0a7070c0979e2811324aa5"sv);
}

TEST(AlgorithmExamples, kmac_part)
{
    // --8<-- [start:part]
    std::array<uint8_t, 32> const key = {
        0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f,
        0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f
    };
    std::array<uint8_t, 8> const file = { 0xff, 0xff, 0x00, 0x01, 0x02, 0x03, 0xff, 0xff };

    std::string tag;
    quark_push_iterator it{ int8 | kmac128(key, 32) | base16l, std::back_inserter(tag) };
    it << std::span{ file }.subspan(2, 4); // the selection: offset 2, size 4
    it.finish();                            // the tag is written here
    // tag == "e5780b0d...456ee14e"
    // --8<-- [end:part]
    EXPECT_EQ(tag, "e5780b0d3ea6f7d3a429c5706aa43a00fadbd7d49628839e3187243f456ee14e"sv);
}

TEST(AlgorithmExamples, kmac_kmac256)
{
    // --8<-- [start:kmac256]
    std::array<uint8_t, 32> const key = {
        0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f,
        0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f
    };
    std::array<uint8_t, 4> const data = { 0x00, 0x01, 0x02, 0x03 };

    std::string tag;
    (quark_push_iterator{ int8 | kmac256(key, 64, "My Tagged Application"sv) | base16l, std::back_inserter(tag) } << std::span{ data }).finish();
    // tag == "20c570c3...7773a8dd": NIST, KMAC sample 4
    // --8<-- [end:kmac256]
    EXPECT_EQ(tag, "20c570c31346f703c9ac36c61c03cb64c3970d0cfc787e9b79599d273a68d2f7f69d4cc3de9d104a351689f27cf6f5951f0103f33f4f24871024d9c27773a8dd"sv);
}

TEST(AlgorithmExamples, kmac_shorter)
{
    // --8<-- [start:shorter]
    std::array<uint8_t, 32> const key = {
        0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f,
        0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f
    };
    std::array<uint8_t, 4> const data = { 0x00, 0x01, 0x02, 0x03 };

    std::string tag;
    (quark_push_iterator{ int8 | kmac128(key, 16) | base16l, std::back_inserter(tag) } << std::span{ data }).finish();
    // tag == "a23543cf...154bc63d": not the start of the 32-byte tag
    // --8<-- [end:shorter]
    EXPECT_EQ(tag, "a23543cf6ade5db704d2c30f154bc63d"sv);
}

TEST(AlgorithmExamples, kmac_xof)
{
    // --8<-- [start:xof]
    std::array<uint8_t, 32> const key = {
        0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f,
        0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f
    };
    std::array<uint8_t, 4> const data = { 0x00, 0x01, 0x02, 0x03 };

    std::string tag;
    (quark_push_iterator{ int8 | kmacxof128(key, 32) | base16l, std::back_inserter(tag) } << std::span{ data }).finish();
    // tag == "cd83740b...acd6ec35": NIST, KMACXOF sample 1
    // --8<-- [end:xof]
    EXPECT_EQ(tag, "cd83740bbd92ccc8cf032b1481a0f4460e7ca9dd12b08a0c4031178bacd6ec35"sv);
}

TEST(AlgorithmExamples, kmac_empty)
{
    // --8<-- [start:empty]
    std::array<uint8_t, 32> const key = {
        0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f,
        0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f
    };

    std::string tag;
    quark_push_iterator{ int8 | kmac128(key, 32) | base16l, std::back_inserter(tag) }.finish();
    // tag == "58e8a994...3fe9557c"
    // --8<-- [end:empty]
    EXPECT_EQ(tag, "58e8a99428d57617aa5caeae1de3db108af411286e64a00a6e1f308c3fe9557c"sv);
}

#endif
