/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/bcrypt.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/bcrypt.html), the sections are named by their ids.
#include <gtest/gtest.h>

#include "../test_common.hpp"

#if DATAFORGE_TEST_FULL_SUITE

// --8<-- [start:includes]
#include <array>
#include <cstdint>
#include <iterator>
#include <string>
#include <string_view>

#include "dataforge/quark_push_iterator.hpp"
#include "dataforge/hashes/bcrypt.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, bcrypt_hash)
{
    // --8<-- [start:hash]
    std::array<uint8_t, 16> const salt = { 0x3f, 0xfb, 0x2a, 0xfb, 0x03, 0x50, 0x91, 0xe9,
        0xa2, 0xcf, 0x86, 0xce, 0x4d, 0xba, 0x8e, 0xd2 };
    std::string const s = bcrypt_hash("password"sv, salt, 10);
    // s == "$2b$10$N9qo8uLOickgx2ZMRZoMye
    //       8fOsiTWZqYtkxvXkKm8BMzjT7t/vIdq"
    // --8<-- [end:hash]
    EXPECT_EQ(s, "$2b$10$N9qo8uLOickgx2ZMRZoMye8fOsiTWZqYtkxvXkKm8BMzjT7t/vIdq"sv);
}

TEST(AlgorithmExamples, bcrypt_verify)
{
    // --8<-- [start:verify]
    std::string_view stored = "$2y$12$4Umg0rCJwMswRw/l.SwHvuQV01coP0eWmGzd61QH2RvAOMANUBGC."sv;
    bool const right = bcrypt_verify("rasmuslerdorf"sv, stored);
    bool const wrong = bcrypt_verify("rasmus"sv, stored);
    std::string_view const answer = right && !wrong ? "the password matches"sv : "it doesn't match"sv;
    // --8<-- [end:verify]
    EXPECT_EQ(answer, "the password matches"sv);
}

TEST(AlgorithmExamples, bcrypt_part)
{
    // --8<-- [start:part]
    std::string_view file = "password=password;"sv;
    std::string_view stored = "$2b$10$N9qo8uLOickgx2ZMRZoMye8fOsiTWZqYtkxvXkKm8BMzjT7t/vIdq"sv;
    bool const right = bcrypt_verify(file.substr(9, 8), stored);  // the selection: offset 9, size 8 - "password"
    std::string_view const answer = right ? "the password matches"sv : "it doesn't match"sv;
    // --8<-- [end:part]
    EXPECT_EQ(answer, "the password matches"sv);
}

TEST(AlgorithmExamples, bcrypt_parse)
{
    // --8<-- [start:parse]
    bcrypt_parts const parts = bcrypt_parse("$2b$10$N9qo8uLOickgx2ZMRZoMye8fOsiTWZqYtkxvXkKm8BMzjT7t/vIdq"sv);
    // parts.version == bcrypt_version::v2b, parts.cost == 10, parts.salt - 16 bytes, parts.hash - 23 bytes

    std::string report = "cost=" + std::to_string(parts.cost) + " salt=";
    (quark_push_iterator{ int8 | base16l, std::back_inserter(report) } << parts.salt).finish();
    // --8<-- [end:parse]
    EXPECT_EQ(report, "cost=10 salt=3ffb2afb035091e9a2cf86ce4dba8ed2"sv);
}

TEST(AlgorithmExamples, bcrypt_long)
{
    // --8<-- [start:long]
    std::array<uint8_t, 16> const salt = { 0x71, 0xd7, 0x9f, 0x82, 0x18, 0xa3, 0x92, 0x59,
        0xa7, 0xa2, 0x9a, 0xab, 0xb2, 0xdb, 0xaf, 0xc3 };
    std::string_view password =
        "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
        "chars after 72 are ignored"sv;
    std::string const s = bcrypt_hash(password, salt, 5);
    std::string const first72 = bcrypt_hash(password.substr(0, 72), salt, 5);
    std::string_view const same = s == first72 ? std::string_view{ s } : ""sv;
    // same == "$2b$05$abcdefghijklmnopqrstuu
    //          5s2v8.iXieOjg/.AySBTTZIIVFJeBui"
    // --8<-- [end:long]
    EXPECT_EQ(same, "$2b$05$abcdefghijklmnopqrstuu5s2v8.iXieOjg/.AySBTTZIIVFJeBui"sv);
}

TEST(AlgorithmExamples, bcrypt_empty)
{
    // --8<-- [start:empty]
    std::array<uint8_t, 16> const salt = { 0x10, 0x41, 0x04, 0x10, 0x41, 0x04, 0x10, 0x41,
        0x04, 0x10, 0x41, 0x04, 0x10, 0x41, 0x04, 0x10 };
    std::string const s = bcrypt_hash(""sv, salt, 5);
    // s == "$2b$05$CCCCCCCCCCCCCCCCCCCCC.
    //       7uG0VCzI2bS7j6ymqJi9CdcdxiRTWNy"
    // --8<-- [end:empty]
    EXPECT_EQ(s, "$2b$05$CCCCCCCCCCCCCCCCCCCCC.7uG0VCzI2bS7j6ymqJi9CdcdxiRTWNy"sv);
}

#endif
