/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/tripledes.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/tripledes.html), the sections are named by their ids.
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
#include "dataforge/ciphers/des.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, tripledes_encrypt)
{
    // --8<-- [start:encrypt]
    std::array<uint8_t, 24> const key = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17
    };
    std::array<uint8_t, 8> const iv = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7 };

    std::string encrypted;
    (quark_push_iterator{ int8 | des(3, key, cbc(iv, padding_type::pkcs)) / int8 | base16l, std::back_inserter(encrypted) } << "The quick brown fox jumps over the lazy dog"sv).finish();
    // encrypted == "db2a7ded...cbe6401b"
    // --8<-- [end:encrypt]
    EXPECT_EQ(encrypted, "db2a7ded4000c9c74d15815a537835bbedf989ed71316d264a838a98829e99980029a4e15e4353195fcb4e2ccbe6401b"sv);
}

TEST(AlgorithmExamples, tripledes_decrypt)
{
    // --8<-- [start:decrypt]
    std::array<uint8_t, 24> const key = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17
    };
    std::array<uint8_t, 8> const iv = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7 };
    std::array<uint8_t, 48> const data = {
        0xdb, 0x2a, 0x7d, 0xed, 0x40, 0x00, 0xc9, 0xc7, 0x4d, 0x15, 0x81, 0x5a, 0x53, 0x78, 0x35, 0xbb,
        0xed, 0xf9, 0x89, 0xed, 0x71, 0x31, 0x6d, 0x26, 0x4a, 0x83, 0x8a, 0x98, 0x82, 0x9e, 0x99, 0x98,
        0x00, 0x29, 0xa4, 0xe1, 0x5e, 0x43, 0x53, 0x19, 0x5f, 0xcb, 0x4e, 0x2c, 0xcb, 0xe6, 0x40, 0x1b
    };

    std::string text;
    (quark_push_iterator{ int8 / des(3, key, cbc(iv, padding_type::pkcs)) | int8, std::back_inserter(text) } << std::span<uint8_t const>{ data }).finish();
    // text == "The quick brown fox jumps over the lazy dog"
    // --8<-- [end:decrypt]
    EXPECT_EQ(text, "The quick brown fox jumps over the lazy dog"sv);
}

TEST(AlgorithmExamples, tripledes_block)
{
    // --8<-- [start:block]
    std::array<uint8_t, 24> const key = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01,
        0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23
    };

    std::string encrypted;
    (quark_push_iterator{ int8 | des(3, key, ecb()) / int8 | base16l, std::back_inserter(encrypted) } << "The qufck brown fox jump"sv).finish();
    // encrypted == "a826fd8c...d9b6b900"
    // --8<-- [end:block]
    EXPECT_EQ(encrypted, "a826fd8ce53b855fcce21c8112256fe668d5c05dd9b6b900"sv);
}

#endif
