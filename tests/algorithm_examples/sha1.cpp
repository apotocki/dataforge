/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/sha1.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/sha1.html), the sections are named by their ids.
#include <gtest/gtest.h>

#include "../test_common.hpp"

#if DATAFORGE_TEST_FULL_SUITE

// --8<-- [start:includes]
#include <iterator>
#include <string>
#include <string_view>

#include "dataforge/quark_push_iterator.hpp"
#include "dataforge/hashes/sha1.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, sha1_abc)
{
    // --8<-- [start:abc]
    std::string hash;
    (quark_push_iterator{ int8 | sha1 | base16l, std::back_inserter(hash) } << "abc"sv).finish();
    // hash == "a9993e36...9cd0d89d": the 20 bytes in hex, as sha1sum prints them
    // --8<-- [end:abc]
    EXPECT_EQ(hash, "a9993e364706816aba3e25717850c26c9cd0d89d"sv);
}

TEST(AlgorithmExamples, sha1_part)
{
    // --8<-- [start:part]
    std::string_view file = "Hello, abc!"sv;

    std::string hash;
    quark_push_iterator it{ int8 | sha1 | base16l, std::back_inserter(hash) };
    it << file.substr(7, 3);   // the selection: offset 7, size 3 - "abc"
    it.finish();               // the hash is written here
    // hash == "a9993e36...9cd0d89d"
    // --8<-- [end:part]
    EXPECT_EQ(hash, "a9993e364706816aba3e25717850c26c9cd0d89d"sv);
}

TEST(AlgorithmExamples, sha1_long)
{
    // --8<-- [start:long]
    std::string hash;
    (quark_push_iterator{ int8 | sha1 | base16l, std::back_inserter(hash) }
        << "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"sv).finish();
    // hash == "84983e44...e54670f1": 56 bytes and the length need two 64-byte blocks
    // --8<-- [end:long]
    EXPECT_EQ(hash, "84983e441c3bd26ebaae4aa1f95129e5e54670f1"sv);
}

TEST(AlgorithmExamples, sha1_empty)
{
    // --8<-- [start:empty]
    std::string hash;
    quark_push_iterator{ int8 | sha1 | base16l, std::back_inserter(hash) }.finish();
    // hash == "da39a3ee...afd80709": the hash of an empty file
    // --8<-- [end:empty]
    EXPECT_EQ(hash, "da39a3ee5e6b4b0d3255bfef95601890afd80709"sv);
}

#endif
