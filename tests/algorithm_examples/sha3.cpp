/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/sha3.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/sha3.html), the sections are named by their ids.
#include <gtest/gtest.h>

#include "../test_common.hpp"

#if DATAFORGE_TEST_FULL_SUITE

// --8<-- [start:includes]
#include <iterator>
#include <string>
#include <string_view>

#include "dataforge/quark_push_iterator.hpp"
#include "dataforge/hashes/sha3.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, sha3_abc)
{
    // --8<-- [start:abc]
    std::string hash;
    (quark_push_iterator{ int8 | sha3_256 | base16l, std::back_inserter(hash) } << "abc"sv).finish();
    // hash == "3a985da7...11431532": the 32 bytes in hex, as sha3sum -a 256 prints them
    // --8<-- [end:abc]
    EXPECT_EQ(hash, "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"sv);
}

TEST(AlgorithmExamples, sha3_part)
{
    // --8<-- [start:part]
    std::string_view file = "Hello, abc!"sv;

    std::string hash;
    quark_push_iterator it{ int8 | sha3_256 | base16l, std::back_inserter(hash) };
    it << file.substr(7, 3);   // the selection: offset 7, size 3 - "abc"
    it.finish();               // the hash is written here
    // hash == "3a985da7...11431532"
    // --8<-- [end:part]
    EXPECT_EQ(hash, "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"sv);
}

TEST(AlgorithmExamples, sha3_empty)
{
    // --8<-- [start:empty]
    std::string hash;
    quark_push_iterator{ int8 | sha3_256 | base16l, std::back_inserter(hash) }.finish();
    // hash == "a7ffc6f8...80f8434a": the hash of an empty file
    // --8<-- [end:empty]
    EXPECT_EQ(hash, "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"sv);
}

TEST(AlgorithmExamples, sha3_sha3512)
{
    // --8<-- [start:sha3512]
    std::string hash;
    (quark_push_iterator{ int8 | sha3_512 | base16l, std::back_inserter(hash) } << "abc"sv).finish();
    // hash == "b751850b...4eec53f0": 64 bytes, nothing in common with SHA3-256's
    // --8<-- [end:sha3512]
    EXPECT_EQ(hash, "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"sv);
}

#endif
