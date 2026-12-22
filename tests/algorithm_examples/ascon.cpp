/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/ascon.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/ascon.html), the sections are named by their ids.
#include <gtest/gtest.h>

#include "../test_common.hpp"

#if DATAFORGE_TEST_FULL_SUITE

// --8<-- [start:includes]
#include <array>
#include <cstdint>
#include <iterator>
#include <string>
#include <string_view>

#include "dataforge/quark_push_iterator.hpp"
#include "dataforge/hashes/ascon.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, ascon_abc)
{
    // --8<-- [start:abc]
    std::string hash;
    (quark_push_iterator{ int8 | ascon_hash256 | base16l, std::back_inserter(hash) } << "abc"sv).finish();
    // hash == "45aa0343...c20935cf": Ascon-Hash256
    // --8<-- [end:abc]
    EXPECT_EQ(hash, "45aa03431c3c829b3b066f33e844b0cc4d20a45af92d3dcfdf34f40fc20935cf"sv);
}

TEST(AlgorithmExamples, ascon_part)
{
    // --8<-- [start:part]
    std::string_view file = "Hello, abc!"sv;

    std::string hash;
    quark_push_iterator it{ int8 | ascon_hash256 | base16l, std::back_inserter(hash) };
    it << file.substr(7, 3);   // the selection: offset 7, size 3 - "abc"
    it.finish();               // the hash is written here
    // hash == "45aa0343...c20935cf"
    // --8<-- [end:part]
    EXPECT_EQ(hash, "45aa03431c3c829b3b066f33e844b0cc4d20a45af92d3dcfdf34f40fc20935cf"sv);
}

TEST(AlgorithmExamples, ascon_xof)
{
    // --8<-- [start:xof]
    std::string hash;
    (quark_push_iterator{ int8 | ascon_xof128(32) | base16l, std::back_inserter(hash) } << "abc"sv).finish();
    // hash == "b8719861...b20b2f0b": 32 bytes of Ascon-XOF128
    // --8<-- [end:xof]
    EXPECT_EQ(hash, "b87198613d724232505baa68187f925708c009fe6ec13d19ce3c7aa6b20b2f0b"sv);
}

TEST(AlgorithmExamples, ascon_longer)
{
    // --8<-- [start:longer]
    std::string hash;
    (quark_push_iterator{ int8 | ascon_xof128(64) | base16l, std::back_inserter(hash) } << "abc"sv).finish();
    // hash == "b8719861...a7745462": 64 bytes of Ascon-XOF128
    // --8<-- [end:longer]
    EXPECT_EQ(hash, "b87198613d724232505baa68187f925708c009fe6ec13d19ce3c7aa6b20b2f0b23b7aa1a12d7d7b2f5b4ab654b142711ba3acfddc02bc9f5d467c6c5a7745462"sv);
}

TEST(AlgorithmExamples, ascon_custom)
{
    // --8<-- [start:custom]
    std::string hash;
    (quark_push_iterator{ int8 | ascon_cxof128(32, "app"sv) | base16l, std::back_inserter(hash) } << "abc"sv).finish();
    // hash == "48122ec7...de533536": Ascon-CXOF128 for "app"
    // --8<-- [end:custom]
    EXPECT_EQ(hash, "48122ec770077b0ee9db40221030c5e13a1db3369b7f86bc6329fa31de533536"sv);
}

TEST(AlgorithmExamples, ascon_vector)
{
    // --8<-- [start:vector]
    std::array<uint8_t, 4> const data = { 0x00, 0x01, 0x02, 0x03 };
    std::array<uint8_t, 4> const custom = { 0x10, 0x11, 0x12, 0x13 };

    std::string hash;
    (quark_push_iterator{ int8 | ascon_cxof128(64, custom) | base16l, std::back_inserter(hash) } << data).finish();
    // hash == "039e4a77...9970aec5": a known answer of ascon-c
    // --8<-- [end:vector]
    EXPECT_EQ(hash, "039e4a77797d5ae86d7e3ff5f73e064285a1ad01d49b2e82ccff8d1ea275d8434d2b29dce105830548fe619e35927d67401c577ea98a4f94f671bf069970aec5"sv);
}

TEST(AlgorithmExamples, ascon_empty)
{
    // --8<-- [start:empty]
    std::string hash;
    quark_push_iterator{ int8 | ascon_hash256 | base16l, std::back_inserter(hash) }.finish();
    // hash == "0b3be585...304d92b2": the hash of an empty file
    // --8<-- [end:empty]
    EXPECT_EQ(hash, "0b3be5850f2f6b98caf29f8fdea89b64a1fa70aa249b8f839bd53baa304d92b2"sv);
}

#endif
