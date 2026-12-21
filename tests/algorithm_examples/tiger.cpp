/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/tiger.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/tiger.html), the sections are named by their ids.
#include <gtest/gtest.h>

#include "../test_common.hpp"

#if DATAFORGE_TEST_FULL_SUITE

// --8<-- [start:includes]
#include <iterator>
#include <string>
#include <string_view>

#include "dataforge/quark_push_iterator.hpp"
#include "dataforge/hashes/tiger.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, tiger_abc)
{
    // --8<-- [start:abc]
    std::string hash;
    (quark_push_iterator{ int8 | tiger192_3 | base16l, std::back_inserter(hash) } << "abc"sv).finish();
    // hash == "2aab1484...957b5f93": Tiger/192, 3 passes, as rhash --tiger prints it
    // --8<-- [end:abc]
    EXPECT_EQ(hash, "2aab1484e8c158f2bfb8c5ff41b57a525129131c957b5f93"sv);
}

TEST(AlgorithmExamples, tiger_part)
{
    // --8<-- [start:part]
    std::string_view file = "Hello, abc!"sv;

    std::string hash;
    quark_push_iterator it{ int8 | tiger192_3 | base16l, std::back_inserter(hash) };
    it << file.substr(7, 3);   // the selection: offset 7, size 3 - "abc"
    it.finish();               // the hash is written here
    // hash == "2aab1484...957b5f93"
    // --8<-- [end:part]
    EXPECT_EQ(hash, "2aab1484e8c158f2bfb8c5ff41b57a525129131c957b5f93"sv);
}

TEST(AlgorithmExamples, tiger_fox)
{
    // --8<-- [start:fox]
    std::string hash;
    (quark_push_iterator{ int8 | tiger192_3 | base16l, std::back_inserter(hash) } << "The quick brown fox jumps over the lazy dog"sv).finish();
    // hash == "6d12a41e...d2c5b075"
    // --8<-- [end:fox]
    EXPECT_EQ(hash, "6d12a41e72e644f017b6f0e2f7b44c6285f06dd5d2c5b075"sv);
}

TEST(AlgorithmExamples, tiger_tiger128)
{
    // --8<-- [start:tiger128]
    std::string hash;
    (quark_push_iterator{ int8 | tiger128_3 | base16l, std::back_inserter(hash) } << "The quick brown fox jumps over the lazy dog"sv).finish();
    // hash == "6d12a41e...f7b44c62": the first 16 bytes of Tiger/192
    // --8<-- [end:tiger128]
    EXPECT_EQ(hash, "6d12a41e72e644f017b6f0e2f7b44c62"sv);
}

TEST(AlgorithmExamples, tiger_tiger2)
{
    // --8<-- [start:tiger2]
    std::string hash;
    (quark_push_iterator{ int8 | tiger2_192 | base16l, std::back_inserter(hash) } << "The quick brown fox jumps over the lazy dog"sv).finish();
    // hash == "976abff8...8b4976d8": Tiger2, padded with 0x80
    // --8<-- [end:tiger2]
    EXPECT_EQ(hash, "976abff8062a2e9dcea3a1ace966ed9c19cb85558b4976d8"sv);
}

TEST(AlgorithmExamples, tiger_passes4)
{
    // --8<-- [start:passes4]
    std::string hash;
    (quark_push_iterator{ int8 | tiger192_4 | base16l, std::back_inserter(hash) } << "The quick brown fox jumps over the lazy dog"sv).finish();
    // hash == "c1f3a704...c4f1dc6f": 4 passes
    // --8<-- [end:passes4]
    EXPECT_EQ(hash, "c1f3a704e9f6267e9f75fa47191f83c354100a04c4f1dc6f"sv);
}

TEST(AlgorithmExamples, tiger_empty)
{
    // --8<-- [start:empty]
    std::string hash;
    quark_push_iterator{ int8 | tiger192_3 | base16l, std::back_inserter(hash) }.finish();
    // hash == "3293ac63...2dde73f3": the hash of an empty file
    // --8<-- [end:empty]
    EXPECT_EQ(hash, "3293ac630c13f0245f92bbb1766e16167a4e58492dde73f3"sv);
}

#endif
