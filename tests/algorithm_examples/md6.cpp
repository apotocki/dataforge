/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/md6.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/md6.html), the sections are named by their ids.
#include <gtest/gtest.h>

#include "../test_common.hpp"

#if DATAFORGE_TEST_FULL_SUITE

// --8<-- [start:includes]
#include <iterator>
#include <string>
#include <string_view>

#include "dataforge/quark_push_iterator.hpp"
#include "dataforge/hashes/md6.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, md6_abc)
{
    // --8<-- [start:abc]
    std::string hash;
    (quark_push_iterator{ int8 | md6(256) | base16l, std::back_inserter(hash) } << "abc"sv).finish();
    // hash == "230637d4...d0d8b2c5": MD6-256, 104 rounds, the tree of 64 levels
    // --8<-- [end:abc]
    EXPECT_EQ(hash, "230637d4e6845cf0d092b558e87625f03881dd53a7439da34cf3b94ed0d8b2c5"sv);
}

TEST(AlgorithmExamples, md6_part)
{
    // --8<-- [start:part]
    std::string_view file = "Hello, abc!"sv;

    std::string hash;
    quark_push_iterator it{ int8 | md6(256) | base16l, std::back_inserter(hash) };
    it << file.substr(7, 3);   // the selection: offset 7, size 3 - "abc"
    it.finish();               // the hash is written here
    // hash == "230637d4...d0d8b2c5"
    // --8<-- [end:part]
    EXPECT_EQ(hash, "230637d4e6845cf0d092b558e87625f03881dd53a7439da34cf3b94ed0d8b2c5"sv);
}

TEST(AlgorithmExamples, md6_bits512)
{
    // --8<-- [start:bits512]
    std::string hash;
    (quark_push_iterator{ int8 | md6(512) | base16l, std::back_inserter(hash) } << "abc"sv).finish();
    // hash == "00918245...b7d9b457": MD6-512, a hash of its own, 168 rounds
    // --8<-- [end:bits512]
    EXPECT_EQ(hash, "00918245271e377a7ffb202b90f3bda5477d8feab12d8a3a8994ebc55fe6e74ca8341520032eeea3fdef892f2882378f636212af4b2683ccf80bf025b7d9b457"sv);
}

TEST(AlgorithmExamples, md6_keyed)
{
    // --8<-- [start:keyed]
    std::string hash;
    (quark_push_iterator{ int8 | md6(256, 0, "abcde12345"_bs) | base16l, std::back_inserter(hash) } << "abc"sv).finish();
    // hash == "80912a62...ca8e9ea0": keyed, a MAC; rounds 0 - the default
    // --8<-- [end:keyed]
    EXPECT_EQ(hash, "80912a62aede4d4b263954767ea64efbcf9fc5ff6c02efb60284d05fca8e9ea0"sv);
}

TEST(AlgorithmExamples, md6_rounds)
{
    // --8<-- [start:rounds]
    std::string hash;
    (quark_push_iterator{ int8 | md6(256, 5) | base16l, std::back_inserter(hash) } << "abc"sv).finish();
    // hash == "8854c14d...be48cec8": 5 rounds, the example of the MD6 report
    // --8<-- [end:rounds]
    EXPECT_EQ(hash, "8854c14dc284f840ed71ad7ba542855ce189633e48c797a55121a746be48cec8"sv);
}

TEST(AlgorithmExamples, md6_sequential)
{
    // --8<-- [start:sequential]
    std::string hash;
    (quark_push_iterator{ int8 | md6(256, 0, cbyte_span_t{}, 0) | base16l, std::back_inserter(hash) } << "abc"sv).finish();
    // hash == "93c70c8d...9ec7b365": mode control L = 0, the sequential mode
    // --8<-- [end:sequential]
    EXPECT_EQ(hash, "93c70c8d38e1d0b583024a3f17c95fe23b3a19bfad96d567f1e522b89ec7b365"sv);
}

TEST(AlgorithmExamples, md6_empty)
{
    // --8<-- [start:empty]
    std::string hash;
    quark_push_iterator{ int8 | md6(256) | base16l, std::back_inserter(hash) }.finish();
    // hash == "bca38b24...258f04ca": the hash of an empty file
    // --8<-- [end:empty]
    EXPECT_EQ(hash, "bca38b24a804aa37d821d31af00f5598230122c5bbfc4c4ad5ed40e4258f04ca"sv);
}

#endif
