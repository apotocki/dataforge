/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/scrypt.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/scrypt.html), the sections are named by their ids.
#include <gtest/gtest.h>

#include "../test_common.hpp"

#if DATAFORGE_TEST_FULL_SUITE

// --8<-- [start:includes]
#include <array>
#include <cstdint>
#include <iterator>
#include <span>
#include <string>
#include <string_view>

#include "dataforge/quark_push_iterator.hpp"
#include "dataforge/hashes/scrypt.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, scrypt_rfc7914)
{
    // --8<-- [start:rfc7914]
    std::string key;
    (quark_push_iterator{ int8 | scrypt("SodiumChloride"sv, 16384, 8, 1, 64) | base16l, std::back_inserter(key) }
        << "pleaseletmein"sv).finish();
    // key == "7023bdcb...45575887": RFC 7914, N = 2^14, r = 8, p = 1
    // --8<-- [end:rfc7914]
    EXPECT_EQ(key, "7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2d5432955613f0fcf62d49705242a9af9e61e85dc0d651e40dfcf017b45575887"sv);
}

TEST(AlgorithmExamples, scrypt_part)
{
    // --8<-- [start:part]
    std::string_view file = "password=pleaseletmein;"sv;

    std::string key;
    quark_push_iterator it{ int8 | scrypt("SodiumChloride"sv, 16384, 8, 1, 64) | base16l, std::back_inserter(key) };
    it << file.substr(9, 13);  // the selection: offset 9, size 13 - "pleaseletmein"
    it.finish();               // the key is derived here
    // key == "7023bdcb...45575887"
    // --8<-- [end:part]
    EXPECT_EQ(key, "7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2d5432955613f0fcf62d49705242a9af9e61e85dc0d651e40dfcf017b45575887"sv);
}

TEST(AlgorithmExamples, scrypt_lanes)
{
    // --8<-- [start:lanes]
    std::string key;
    (quark_push_iterator{ int8 | scrypt("NaCl"sv, 1024, 8, 16, 64) | base16l, std::back_inserter(key) }
        << "password"sv).finish();
    // key == "fdbabe1c...a2cc0640": RFC 7914, p = 16
    // --8<-- [end:lanes]
    EXPECT_EQ(key, "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b3731622eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640"sv);
}

TEST(AlgorithmExamples, scrypt_litecoin)
{
    // --8<-- [start:litecoin]
    std::array<uint8_t, 80> const header = {
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0xd9, 0xce, 0xd4, 0xed, 0x11, 0x30, 0xf7, 0xb7, 0xfa, 0xad, 0x9b, 0xe2,
        0x53, 0x23, 0xff, 0xaf, 0xa3, 0x32, 0x32, 0xa1, 0x7c, 0x3e, 0xdf, 0x6c, 0xfd, 0x97, 0xbe, 0xe6,
        0xba, 0xfb, 0xdd, 0x97, 0xb9, 0xaa, 0x8e, 0x4e, 0xf0, 0xff, 0x0f, 0x1e, 0xcd, 0x51, 0x3f, 0x7c
    };

    std::string hash;
    (quark_push_iterator{ int8 | scrypt(header, 1024, 1, 1, 32) | base16l, std::back_inserter(hash) }
        << std::span{ header }).finish();
    // hash == "001e67b0...0c050000": a little-endian number below the block's target
    // --8<-- [end:litecoin]
    EXPECT_EQ(hash, "001e67b013726fd7382e9acb69165b4b6316227fb3156b5b414ba6340c050000"sv);
}

TEST(AlgorithmExamples, scrypt_empty)
{
    // --8<-- [start:empty]
    std::string key;
    quark_push_iterator{ int8 | scrypt(""sv, 16, 1, 1, 64) | base16l, std::back_inserter(key) }.finish();
    // key == "77d65762...38d18906": RFC 7914
    // --8<-- [end:empty]
    EXPECT_EQ(key, "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906"sv);
}

#endif
