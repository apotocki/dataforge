/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/whirlpool.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/whirlpool.html), the sections are named by their ids.
#include <gtest/gtest.h>

#include "../test_common.hpp"

#if DATAFORGE_TEST_FULL_SUITE

// --8<-- [start:includes]
#include <iterator>
#include <string>
#include <string_view>

#include "dataforge/quark_push_iterator.hpp"
#include "dataforge/hashes/whirlpool.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, whirlpool_abc)
{
    // --8<-- [start:abc]
    std::string hash;
    (quark_push_iterator{ int8 | whirlpool | base16l, std::back_inserter(hash) } << "abc"sv).finish();
    // hash == "4e2448a4...76d4eef5": the 64 bytes in hex, as rhash --whirlpool prints them
    // --8<-- [end:abc]
    EXPECT_EQ(hash, "4e2448a4c6f486bb16b6562c73b4020bf3043e3a731bce721ae1b303d97e6d4c7181eebdb6c57e277d0e34957114cbd6c797fc9d95d8b582d225292076d4eef5"sv);
}

TEST(AlgorithmExamples, whirlpool_part)
{
    // --8<-- [start:part]
    std::string_view file = "Hello, abc!"sv;

    std::string hash;
    quark_push_iterator it{ int8 | whirlpool | base16l, std::back_inserter(hash) };
    it << file.substr(7, 3);   // the selection: offset 7, size 3 - "abc"
    it.finish();               // the hash is written here
    // hash == "4e2448a4...76d4eef5"
    // --8<-- [end:part]
    EXPECT_EQ(hash, "4e2448a4c6f486bb16b6562c73b4020bf3043e3a731bce721ae1b303d97e6d4c7181eebdb6c57e277d0e34957114cbd6c797fc9d95d8b582d225292076d4eef5"sv);
}

TEST(AlgorithmExamples, whirlpool_fox)
{
    // --8<-- [start:fox]
    std::string hash;
    (quark_push_iterator{ int8 | whirlpool | base16l, std::back_inserter(hash) } << "The quick brown fox jumps over the lazy dog"sv).finish();
    // hash == "b97de512...82c3fb35"
    // --8<-- [end:fox]
    EXPECT_EQ(hash, "b97de512e91e3828b40d2b0fdce9ceb3c4a71f9bea8d88e75c4fa854df36725fd2b52eb6544edcacd6f8beddfea403cb55ae31f03ad62a5ef54e42ee82c3fb35"sv);
}

TEST(AlgorithmExamples, whirlpool_empty)
{
    // --8<-- [start:empty]
    std::string hash;
    quark_push_iterator{ int8 | whirlpool | base16l, std::back_inserter(hash) }.finish();
    // hash == "19fa61d7...42a66eb3": the hash of an empty file
    // --8<-- [end:empty]
    EXPECT_EQ(hash, "19fa61d75522a4669b44e39c1d2e1726c530232130d407f89afee0964997f7a73e83be698b288febcf88e3e03c4f0757ea8964e59b63d93708b138cc42a66eb3"sv);
}

#endif
