/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/ripemd.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/ripemd.html), the sections are named by their ids.
#include <gtest/gtest.h>

#include "../test_common.hpp"

#if DATAFORGE_TEST_FULL_SUITE

// --8<-- [start:includes]
#include <iterator>
#include <string>
#include <string_view>

#include "dataforge/quark_push_iterator.hpp"
#include "dataforge/hashes/ripemd.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, ripemd_abc)
{
    // --8<-- [start:abc]
    std::string hash;
    (quark_push_iterator{ int8 | ripemd160 | base16l, std::back_inserter(hash) } << "abc"sv).finish();
    // hash == "8eb208f7...f15a0bfc": the 20 bytes in hex, as openssl dgst -ripemd160 prints them
    // --8<-- [end:abc]
    EXPECT_EQ(hash, "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"sv);
}

TEST(AlgorithmExamples, ripemd_part)
{
    // --8<-- [start:part]
    std::string_view file = "Hello, abc!"sv;

    std::string hash;
    quark_push_iterator it{ int8 | ripemd160 | base16l, std::back_inserter(hash) };
    it << file.substr(7, 3);   // the selection: offset 7, size 3 - "abc"
    it.finish();               // the hash is written here
    // hash == "8eb208f7...f15a0bfc"
    // --8<-- [end:part]
    EXPECT_EQ(hash, "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"sv);
}

TEST(AlgorithmExamples, ripemd_ripemd128)
{
    // --8<-- [start:ripemd128]
    std::string hash;
    (quark_push_iterator{ int8 | ripemd128 | base16l, std::back_inserter(hash) } << "abc"sv).finish();
    // hash == "c14a1219...69144c77": 16 bytes, nothing in common with RIPEMD-160's
    // --8<-- [end:ripemd128]
    EXPECT_EQ(hash, "c14a12199c66e4ba84636b0f69144c77"sv);
}

TEST(AlgorithmExamples, ripemd_ripemd320)
{
    // --8<-- [start:ripemd320]
    std::string hash;
    (quark_push_iterator{ int8 | ripemd320 | base16l, std::back_inserter(hash) } << "a"sv).finish();
    // hash == "ce788506...970dff5d": 40 bytes, a test vector of the authors
    // --8<-- [end:ripemd320]
    EXPECT_EQ(hash, "ce78850638f92658a5a585097579926dda667a5716562cfcf6fbe77f63542f99b04705d6970dff5d"sv);
}

TEST(AlgorithmExamples, ripemd_empty)
{
    // --8<-- [start:empty]
    std::string hash;
    quark_push_iterator{ int8 | ripemd160 | base16l, std::back_inserter(hash) }.finish();
    // hash == "9c1185a5...b2258d31": the hash of an empty file
    // --8<-- [end:empty]
    EXPECT_EQ(hash, "9c1185a5c5e9fc54612808977ee8f548b2258d31"sv);
}

#endif
