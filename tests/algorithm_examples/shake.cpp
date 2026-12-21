/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/shake.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/shake.html), the sections are named by their ids.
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

TEST(AlgorithmExamples, shake_abc)
{
    // --8<-- [start:abc]
    std::string hash;
    (quark_push_iterator{ int8 | shake_128(256) | base16l, std::back_inserter(hash) } << "abc"sv).finish();
    // hash == "5881092d...940f2cc8": 256 bits of SHAKE128, as hashlib.shake_128(b"abc").hexdigest(32)
    // --8<-- [end:abc]
    EXPECT_EQ(hash, "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8"sv);
}

TEST(AlgorithmExamples, shake_part)
{
    // --8<-- [start:part]
    std::string_view file = "Hello, abc!"sv;

    std::string hash;
    quark_push_iterator it{ int8 | shake_128(256) | base16l, std::back_inserter(hash) };
    it << file.substr(7, 3);   // the selection: offset 7, size 3 - "abc"
    it.finish();               // the output is written here
    // hash == "5881092d...940f2cc8"
    // --8<-- [end:part]
    EXPECT_EQ(hash, "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8"sv);
}

TEST(AlgorithmExamples, shake_shake256)
{
    // --8<-- [start:shake256]
    std::string hash;
    (quark_push_iterator{ int8 | shake_256(512) | base16l, std::back_inserter(hash) } << "abc"sv).finish();
    // hash == "48336660...01e751e4": 512 bits of SHAKE256
    // --8<-- [end:shake256]
    EXPECT_EQ(hash, "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4"sv);
}

TEST(AlgorithmExamples, shake_shorter)
{
    // --8<-- [start:shorter]
    std::string hash;
    (quark_push_iterator{ int8 | shake_256(256) | base16l, std::back_inserter(hash) } << "abc"sv).finish();
    // hash == "48336660...e78b5739": the beginning of the 512 bits
    // --8<-- [end:shorter]
    EXPECT_EQ(hash, "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739"sv);
}

TEST(AlgorithmExamples, shake_empty)
{
    // --8<-- [start:empty]
    std::string hash;
    quark_push_iterator{ int8 | shake_128(256) | base16l, std::back_inserter(hash) }.finish();
    // hash == "7f9c2ba4...fa66ef26": the output of an empty file
    // --8<-- [end:empty]
    EXPECT_EQ(hash, "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"sv);
}

#endif
