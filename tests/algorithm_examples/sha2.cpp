/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/sha2.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/sha2.html), the sections are named by their ids.
#include <gtest/gtest.h>

#include "../test_common.hpp"

#if DATAFORGE_TEST_FULL_SUITE

// --8<-- [start:includes]
#include <iterator>
#include <string>
#include <string_view>

#include "dataforge/quark_push_iterator.hpp"
#include "dataforge/hashes/sha2.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, sha2_abc)
{
    // --8<-- [start:abc]
    std::string hash;
    (quark_push_iterator{ int8 | sha256 | base16l, std::back_inserter(hash) } << "abc"sv).finish();
    // hash == "ba7816bf...f20015ad": the 32 bytes in hex, as sha256sum prints them
    // --8<-- [end:abc]
    EXPECT_EQ(hash, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"sv);
}

TEST(AlgorithmExamples, sha2_part)
{
    // --8<-- [start:part]
    std::string_view file = "Hello, abc!"sv;

    std::string hash;
    quark_push_iterator it{ int8 | sha256 | base16l, std::back_inserter(hash) };
    it << file.substr(7, 3);   // the selection: offset 7, size 3 - "abc"
    it.finish();               // the hash is written here
    // hash == "ba7816bf...f20015ad"
    // --8<-- [end:part]
    EXPECT_EQ(hash, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"sv);
}

TEST(AlgorithmExamples, sha2_empty)
{
    // --8<-- [start:empty]
    std::string hash;
    quark_push_iterator{ int8 | sha256 | base16l, std::back_inserter(hash) }.finish();
    // hash == "e3b0c442...7852b855": the hash of an empty file
    // --8<-- [end:empty]
    EXPECT_EQ(hash, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"sv);
}

TEST(AlgorithmExamples, sha2_sha512)
{
    // --8<-- [start:sha512]
    std::string hash;
    (quark_push_iterator{ int8 | sha512 | base16l, std::back_inserter(hash) } << "abc"sv).finish();
    // hash == "ddaf35a1...a54ca49f": 64 bytes, nothing in common with SHA-256's
    // --8<-- [end:sha512]
    EXPECT_EQ(hash, "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"sv);
}

#endif
