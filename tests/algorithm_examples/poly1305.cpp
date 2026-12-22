/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/poly1305.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/poly1305.html), the sections are named by their ids.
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
#include "dataforge/ciphers/poly1305.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, poly1305_rfc8439)
{
    // --8<-- [start:rfc8439]
    std::array<uint8_t, 32> const key = {
        0x85, 0xd6, 0xbe, 0x78, 0x57, 0x55, 0x6d, 0x33, 0x7f, 0x44, 0x52, 0xfe, 0x42, 0xd5, 0x06, 0xa8,
        0x01, 0x03, 0x80, 0x8a, 0xfb, 0x0d, 0xb2, 0xfd, 0x4a, 0xbf, 0xf6, 0xaf, 0x41, 0x49, 0xf5, 0x1b
    };

    std::string tag;
    (quark_push_iterator{ int8 | poly1305(key) | base16l, std::back_inserter(tag) } << "Cryptographic Forum Research Group"sv).finish();
    // tag == "a8061dc1...0c0127a9": RFC 8439, 2.5.2
    // --8<-- [end:rfc8439]
    EXPECT_EQ(tag, "a8061dc1305136c6c22b8baf0c0127a9"sv);
}

TEST(AlgorithmExamples, poly1305_part)
{
    // --8<-- [start:part]
    std::array<uint8_t, 32> const key = {
        0x85, 0xd6, 0xbe, 0x78, 0x57, 0x55, 0x6d, 0x33, 0x7f, 0x44, 0x52, 0xfe, 0x42, 0xd5, 0x06, 0xa8,
        0x01, 0x03, 0x80, 0x8a, 0xfb, 0x0d, 0xb2, 0xfd, 0x4a, 0xbf, 0xf6, 0xaf, 0x41, 0x49, 0xf5, 0x1b
    };
    std::string_view file = "Message: Cryptographic Forum Research Group."sv;

    std::string tag;
    quark_push_iterator it{ int8 | poly1305(key) | base16l, std::back_inserter(tag) };
    it << file.substr(9, 34);  // the selection: offset 9, size 34
    it.finish();               // the tag is written here
    // tag == "a8061dc1...0c0127a9"
    // --8<-- [end:part]
    EXPECT_EQ(tag, "a8061dc1305136c6c22b8baf0c0127a9"sv);
}

TEST(AlgorithmExamples, poly1305_clamp)
{
    // --8<-- [start:clamp]
    std::array<uint8_t, 32> const key = {
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    };

    std::string tag;
    (quark_push_iterator{ int8 | poly1305(key) | base16l, std::back_inserter(tag) } << "abc"sv).finish();
    // tag == "4c61b80e...a2ac880a": r is clamped, its cleared bits do not count
    // --8<-- [end:clamp]
    EXPECT_EQ(tag, "4c61b80ea2ac880aa2ac880aa2ac880a"sv);
}

TEST(AlgorithmExamples, poly1305_rzero)
{
    // --8<-- [start:rzero]
    std::array<uint8_t, 32> const key = {
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x36, 0xe5, 0xf6, 0xb5, 0xc5, 0xe0, 0x60, 0x70, 0xf0, 0xef, 0xca, 0x96, 0x22, 0x7a, 0x86, 0x3e
    };

    std::string tag;
    (quark_push_iterator{ int8 | poly1305(key) | base16l, std::back_inserter(tag) } << "abc"sv).finish();
    // tag == "36e5f6b5...227a863e": r = 0, the tag is s
    // --8<-- [end:rzero]
    EXPECT_EQ(tag, "36e5f6b5c5e06070f0efca96227a863e"sv);
}

TEST(AlgorithmExamples, poly1305_empty)
{
    // --8<-- [start:empty]
    std::array<uint8_t, 32> const key = {
        0x85, 0xd6, 0xbe, 0x78, 0x57, 0x55, 0x6d, 0x33, 0x7f, 0x44, 0x52, 0xfe, 0x42, 0xd5, 0x06, 0xa8,
        0x01, 0x03, 0x80, 0x8a, 0xfb, 0x0d, 0xb2, 0xfd, 0x4a, 0xbf, 0xf6, 0xaf, 0x41, 0x49, 0xf5, 0x1b
    };

    std::string tag;
    quark_push_iterator{ int8 | poly1305(key) | base16l, std::back_inserter(tag) }.finish();
    // tag == "0103808a...4149f51b": s, the key's last 16 bytes
    // --8<-- [end:empty]
    EXPECT_EQ(tag, "0103808afb0db2fd4abff6af4149f51b"sv);
}

#endif
