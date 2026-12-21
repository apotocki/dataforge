/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/blake3.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/blake3.html), the sections are named by their ids.
#include <gtest/gtest.h>

#include "../test_common.hpp"

#if DATAFORGE_TEST_FULL_SUITE

// --8<-- [start:includes]
#include <array>
#include <cstdint>
#include <iterator>
#include <numeric>
#include <string>
#include <string_view>

#include "dataforge/quark_push_iterator.hpp"
#include "dataforge/hashes/blake3.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, blake3_abc)
{
    // --8<-- [start:abc]
    std::string hash;
    (quark_push_iterator{ int8 | blake3() | base16l, std::back_inserter(hash) } << "abc"sv).finish();
    // hash == "6437b3ac...d5bd9d85": the 32 bytes in hex, as b3sum prints them
    // --8<-- [end:abc]
    EXPECT_EQ(hash, "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"sv);
}

TEST(AlgorithmExamples, blake3_part)
{
    // --8<-- [start:part]
    std::string_view file = "Hello, abc!"sv;

    std::string hash;
    quark_push_iterator it{ int8 | blake3() | base16l, std::back_inserter(hash) };
    it << file.substr(7, 3);   // the selection: offset 7, size 3 - "abc"
    it.finish();               // the hash is written here
    // hash == "6437b3ac...d5bd9d85"
    // --8<-- [end:part]
    EXPECT_EQ(hash, "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"sv);
}

TEST(AlgorithmExamples, blake3_long)
{
    // --8<-- [start:long]
    std::string hash;
    (quark_push_iterator{ int8 | blake3(64) | base16l, std::back_inserter(hash) } << "abc"sv).finish();
    // hash == "6437b3ac...d5bd9d85 1fb250ae...3374bf0b": 64 bytes, the first 32 the default hash
    // --8<-- [end:long]
    EXPECT_EQ(hash, "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d851fb250ae7393f5d02813b65d521a0d492d9ba09cf7ce7f4cffd900f23374bf0b"sv);
}

TEST(AlgorithmExamples, blake3_keyed)
{
    // --8<-- [start:keyed]
    std::array<uint8_t, 32> key;
    std::iota(key.begin(), key.end(), uint8_t{ 0 }); // 00 01 02 ... 1F

    std::string tag;
    (quark_push_iterator{ int8 | blake3_keyed(key) | base16l, std::back_inserter(tag) } << "abc"sv).finish();
    // tag == "6da54495...2b8b5532": keyed_hash, a MAC
    // --8<-- [end:keyed]
    EXPECT_EQ(tag, "6da54495d8152f2bcba87bd7282df70901cdb66b4448ed5f4c7bd2852b8b5532"sv);
}

TEST(AlgorithmExamples, blake3_derive)
{
    // --8<-- [start:derive]
    std::string key;
    (quark_push_iterator{ int8 | blake3_derive_key("example.com 2026-12-21 session key"sv) | base16l,
        std::back_inserter(key) } << "abc"sv).finish(); // "abc" is the key material
    // key == "e1868e0c...14a60fe3": a 32-byte key for the context's purpose
    // --8<-- [end:derive]
    EXPECT_EQ(key, "e1868e0c77b90e886830d9e595b5be24e61ae424a6f03d87ae21423914a60fe3"sv);
}

TEST(AlgorithmExamples, blake3_empty)
{
    // --8<-- [start:empty]
    std::string hash;
    quark_push_iterator{ int8 | blake3() | base16l, std::back_inserter(hash) }.finish();
    // hash == "af1349b9...e41f3262": the hash of an empty file
    // --8<-- [end:empty]
    EXPECT_EQ(hash, "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"sv);
}

#endif
