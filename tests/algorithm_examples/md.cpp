/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/md.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/md.html), the sections are named by their ids.
#include <gtest/gtest.h>

#include "../test_common.hpp"

#if DATAFORGE_TEST_FULL_SUITE

// --8<-- [start:includes]
#include <iterator>
#include <string>
#include <string_view>

#include "dataforge/quark_push_iterator.hpp"
#include "dataforge/hashes/md2.hpp"
#include "dataforge/hashes/md4.hpp"
#include "dataforge/hashes/md5.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, md_abc)
{
    // --8<-- [start:abc]
    std::string hash;
    (quark_push_iterator{ int8 | md5 | base16l, std::back_inserter(hash) } << "abc"sv).finish();
    // hash == "90015098...28e17f72": the 16 bytes in hex, as md5sum prints them
    // --8<-- [end:abc]
    EXPECT_EQ(hash, "900150983cd24fb0d6963f7d28e17f72"sv);
}

TEST(AlgorithmExamples, md_part)
{
    // --8<-- [start:part]
    std::string_view file = "Hello, abc!"sv;

    std::string hash;
    quark_push_iterator it{ int8 | md5 | base16l, std::back_inserter(hash) };
    it << file.substr(7, 3);   // the selection: offset 7, size 3 - "abc"
    it.finish();               // the hash is written here
    // hash == "90015098...28e17f72"
    // --8<-- [end:part]
    EXPECT_EQ(hash, "900150983cd24fb0d6963f7d28e17f72"sv);
}

TEST(AlgorithmExamples, md_md4)
{
    // --8<-- [start:md4]
    std::string hash;
    (quark_push_iterator{ int8 | md4 | base16l, std::back_inserter(hash) } << "abc"sv).finish();
    // hash == "a448017a...7aa6729d": nothing in common with the MD5
    // --8<-- [end:md4]
    EXPECT_EQ(hash, "a448017aaf21d8525fc10ae87aa6729d"sv);
}

TEST(AlgorithmExamples, md_md2)
{
    // --8<-- [start:md2]
    std::string hash;
    (quark_push_iterator{ int8 | md2 | base16l, std::back_inserter(hash) } << "abc"sv).finish();
    // hash == "da853b0d...e6ded6bb"
    // --8<-- [end:md2]
    EXPECT_EQ(hash, "da853b0d3f88d99b30283a69e6ded6bb"sv);
}

TEST(AlgorithmExamples, md_empty)
{
    // --8<-- [start:empty]
    std::string hash;
    quark_push_iterator{ int8 | md5 | base16l, std::back_inserter(hash) }.finish();
    // hash == "d41d8cd9...ecf8427e": the MD5 of an empty file
    // --8<-- [end:empty]
    EXPECT_EQ(hash, "d41d8cd98f00b204e9800998ecf8427e"sv);
}

#endif
