/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/blake.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/blake.html), the sections are named by their ids.
#include <gtest/gtest.h>

#include "../test_common.hpp"

#if DATAFORGE_TEST_FULL_SUITE

// --8<-- [start:includes]
#include <array>
#include <cstdint>
#include <iterator>
#include <numeric>
#include <span>
#include <string>
#include <string_view>

#include "dataforge/quark_push_iterator.hpp"
#include "dataforge/hashes/blake.hpp"
#include "dataforge/hashes/blake2sp.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, blake_abc)
{
    // --8<-- [start:abc]
    std::string hash;
    (quark_push_iterator{ int8 | blake2s256 | base16l, std::back_inserter(hash) } << "abc"sv).finish();
    // hash == "508c5e8c...86675982": BLAKE2s-256, the example of RFC 7693
    // --8<-- [end:abc]
    EXPECT_EQ(hash, "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"sv);
}

TEST(AlgorithmExamples, blake_part)
{
    // --8<-- [start:part]
    std::string_view file = "Hello, abc!"sv;

    std::string hash;
    quark_push_iterator it{ int8 | blake2s256 | base16l, std::back_inserter(hash) };
    it << file.substr(7, 3);   // the selection: offset 7, size 3 - "abc"
    it.finish();               // the hash is written here
    // hash == "508c5e8c...86675982"
    // --8<-- [end:part]
    EXPECT_EQ(hash, "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"sv);
}

TEST(AlgorithmExamples, blake_blake2b)
{
    // --8<-- [start:blake2b]
    std::string hash;
    (quark_push_iterator{ int8 | blake2b512 | base16l, std::back_inserter(hash) } << "abc"sv).finish();
    // hash == "ba80a53f...d4009923": the example of RFC 7693, as b2sum prints it
    // --8<-- [end:blake2b]
    EXPECT_EQ(hash, "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"sv);
}

TEST(AlgorithmExamples, blake_keyed)
{
    // --8<-- [start:keyed]
    std::array<uint8_t, 64> key;
    std::iota(key.begin(), key.end(), uint8_t{ 0 }); // 00 01 02 ... 3F

    std::string tag;
    (quark_push_iterator{ int8 | blake2b512_t(std::span{ key }, nullptr) | base16l, std::back_inserter(tag) } << "abc"sv).finish();
    // tag == "06bbc3de...8f8efa51": BLAKE2b-512 under the key, a MAC
    // --8<-- [end:keyed]
    EXPECT_EQ(tag, "06bbc3dedf13a31139498655251b7588ccd3bb5aaa071b2d44d8e0a04095579ed590fbfdcf941f4370ce5ce623624e7a76d33e7a8109dcda9b57d72f8f8efa51"sv);
}

TEST(AlgorithmExamples, blake_blake2sp)
{
    // --8<-- [start:blake2sp]
    std::string hash;
    (quark_push_iterator{ int8 | blake2sp() | base16l, std::back_inserter(hash) } << "abc"sv).finish();
    // hash == "70f75b58...d440a7d5": BLAKE2sp, the hash of RAR 5 archives
    // --8<-- [end:blake2sp]
    EXPECT_EQ(hash, "70f75b58f1fecab821db43c88ad84edde5a52600616cd22517b7bb14d440a7d5"sv);
}

TEST(AlgorithmExamples, blake_blake)
{
    // --8<-- [start:blake]
    std::string hash;
    (quark_push_iterator{ int8 | blake256 | base16l, std::back_inserter(hash) } << "abc"sv).finish();
    // hash == "1833a9fa...b2da5c28": BLAKE-256, the SHA-3 finalist
    // --8<-- [end:blake]
    EXPECT_EQ(hash, "1833a9fa7cf4086bd5fda73da32e5a1d75b4c3f89d5c436369f9d78bb2da5c28"sv);
}

TEST(AlgorithmExamples, blake_empty)
{
    // --8<-- [start:empty]
    std::string hash;
    quark_push_iterator{ int8 | blake2s256 | base16l, std::back_inserter(hash) }.finish();
    // hash == "69217a30...1ed0eef9": the hash of an empty file
    // --8<-- [end:empty]
    EXPECT_EQ(hash, "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9"sv);
}

#endif
