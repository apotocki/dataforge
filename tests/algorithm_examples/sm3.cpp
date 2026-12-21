/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/sm3.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/sm3.html), the sections are named by their ids.
#include <gtest/gtest.h>

#include "../test_common.hpp"

#if DATAFORGE_TEST_FULL_SUITE

// --8<-- [start:includes]
#include <iterator>
#include <string>
#include <string_view>

#include "dataforge/quark_push_iterator.hpp"
#include "dataforge/hashes/sm3.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, sm3_abc)
{
    // --8<-- [start:abc]
    std::string hash;
    (quark_push_iterator{ int8 | sm3 | base16l, std::back_inserter(hash) } << "abc"sv).finish();
    // hash == "66c7f0f4...8f4ba8e0": the 32 bytes in hex, as openssl dgst -sm3 prints them
    // --8<-- [end:abc]
    EXPECT_EQ(hash, "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"sv);
}

TEST(AlgorithmExamples, sm3_part)
{
    // --8<-- [start:part]
    std::string_view file = "Hello, abc!"sv;

    std::string hash;
    quark_push_iterator it{ int8 | sm3 | base16l, std::back_inserter(hash) };
    it << file.substr(7, 3);   // the selection: offset 7, size 3 - "abc"
    it.finish();               // the hash is written here
    // hash == "66c7f0f4...8f4ba8e0"
    // --8<-- [end:part]
    EXPECT_EQ(hash, "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"sv);
}

TEST(AlgorithmExamples, sm3_block)
{
    // --8<-- [start:block]
    std::string hash;
    (quark_push_iterator{ int8 | sm3 | base16l, std::back_inserter(hash) } << "abcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcd"sv).finish();
    // hash == "debe9ff9...9c0c5732": the standard's second example, a whole 64-byte block
    // --8<-- [end:block]
    EXPECT_EQ(hash, "debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732"sv);
}

TEST(AlgorithmExamples, sm3_empty)
{
    // --8<-- [start:empty]
    std::string hash;
    quark_push_iterator{ int8 | sm3 | base16l, std::back_inserter(hash) }.finish();
    // hash == "1ab21d83...5082aa2b": the hash of an empty file
    // --8<-- [end:empty]
    EXPECT_EQ(hash, "1ab21d8355cfa17f8e61194831e81a8f22bec8c728fefb747ed035eb5082aa2b"sv);
}

#endif
