/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/skein.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/skein.html), the sections are named by their ids.
#include <gtest/gtest.h>

#include "../test_common.hpp"

#if DATAFORGE_TEST_FULL_SUITE

// --8<-- [start:includes]
#include <iterator>
#include <string>
#include <string_view>

#include "dataforge/quark_push_iterator.hpp"
#include "dataforge/hashes/skein.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, skein_abc)
{
    // --8<-- [start:abc]
    std::string hash;
    (quark_push_iterator{ int8 | skein512() | base16l, std::back_inserter(hash) } << "abc"sv).finish();
    // hash == "8f5dd9ec...72d96e75": Skein-512-512, Skein 1.3
    // --8<-- [end:abc]
    EXPECT_EQ(hash, "8f5dd9ec798152668e35129496b029a960c9a9b88662f7f9482f110b31f9f93893ecfb25c009baad9e46737197d5630379816a886aa05526d3a70df272d96e75"sv);
}

TEST(AlgorithmExamples, skein_part)
{
    // --8<-- [start:part]
    std::string_view file = "Hello, abc!"sv;

    std::string hash;
    quark_push_iterator it{ int8 | skein512() | base16l, std::back_inserter(hash) };
    it << file.substr(7, 3);   // the selection: offset 7, size 3 - "abc"
    it.finish();               // the hash is written here
    // hash == "8f5dd9ec...72d96e75"
    // --8<-- [end:part]
    EXPECT_EQ(hash, "8f5dd9ec798152668e35129496b029a960c9a9b88662f7f9482f110b31f9f93893ecfb25c009baad9e46737197d5630379816a886aa05526d3a70df272d96e75"sv);
}

TEST(AlgorithmExamples, skein_paper)
{
    // --8<-- [start:paper]
    std::string hash;
    (quark_push_iterator{ int8 | skein512() | base16l, std::back_inserter(hash) } << "\xff"sv).finish();
    // hash == "71b7bce6...f340617a": the one byte 0xFF: the Skein 1.3 paper's first vector
    // --8<-- [end:paper]
    EXPECT_EQ(hash, "71b7bce6fe6452227b9ced6014249e5bf9a9754c3ad618ccc4e0aae16b316cc8ca698d864307ed3e80b6ef1570812ac5272dc409b5a012df2a579102f340617a"sv);
}

TEST(AlgorithmExamples, skein_bits256)
{
    // --8<-- [start:bits256]
    std::string hash;
    (quark_push_iterator{ int8 | skein512(256) | base16l, std::back_inserter(hash) } << "abc"sv).finish();
    // hash == "0977b339...91fe9527": Skein-512 with a 256-bit hash, a hash of its own
    // --8<-- [end:bits256]
    EXPECT_EQ(hash, "0977b339c3c85927071805584d5460d8f20da8389bbe97c59b1cfac291fe9527"sv);
}

TEST(AlgorithmExamples, skein_skein256)
{
    // --8<-- [start:skein256]
    std::string hash;
    (quark_push_iterator{ int8 | skein256() | base16l, std::back_inserter(hash) } << "abc"sv).finish();
    // hash == "258bdec3...c2fc1870": Skein-256-256
    // --8<-- [end:skein256]
    EXPECT_EQ(hash, "258bdec343b9fde1639221a5ae0144a96e552e5288753c5fec76c05fc2fc1870"sv);
}

TEST(AlgorithmExamples, skein_skein1024)
{
    // --8<-- [start:skein1024]
    std::string hash;
    (quark_push_iterator{ int8 | skein1024() | base16l, std::back_inserter(hash) } << "abc"sv).finish();
    // hash == "35a599a0...892a1f1f": Skein-1024-1024, 128 bytes
    // --8<-- [end:skein1024]
    EXPECT_EQ(hash, "35a599a0f91abcdb4cb73c19b8cb8d947742d82c309137a7caed29e8e0a2ca7a9ff9a90c34c1908cc7e7fd99bb15032fb86e76df21b72628399b5f7c3cc209d7bb31c99cd4e19465622a049afbb87c03b5ce3888d17e6e667279ec0aa9b3e2712624c01b5f5bbe1a564220bdcf6990af0c2539019f313fdd7406cca3892a1f1f"sv);
}

TEST(AlgorithmExamples, skein_keyed)
{
    // --8<-- [start:keyed]
    std::string hash;
    (quark_push_iterator{ int8 | skein512(512, "secret"sv) | base16l, std::back_inserter(hash) } << "abc"sv).finish();
    // hash == "9908bb5f...d0f16389": Skein-MAC with the key "secret"
    // --8<-- [end:keyed]
    EXPECT_EQ(hash, "9908bb5f43dab4b5fa7ba898f145a999f8b435034c7c9f206ff7c1efa37ae56fb9715126b2ac7abccb34799a33c5422564bdf66cbeef90aaa454b418d0f16389"sv);
}

TEST(AlgorithmExamples, skein_empty)
{
    // --8<-- [start:empty]
    std::string hash;
    quark_push_iterator{ int8 | skein512() | base16l, std::back_inserter(hash) }.finish();
    // hash == "bc5b4c50...e72cba7a": the hash of an empty file
    // --8<-- [end:empty]
    EXPECT_EQ(hash, "bc5b4c50925519c290cc634277ae3d6257212395cba733bbad37a4af0fa06af41fca7903d06564fea7a2d3730dbdb80c1f85562dfcc070334ea4d1d9e72cba7a"sv);
}

#endif
