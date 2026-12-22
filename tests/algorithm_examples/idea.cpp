/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/idea.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/idea.html), the sections are named by their ids.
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
#include "dataforge/ciphers/idea.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, idea_encrypt)
{
    // --8<-- [start:encrypt]
    std::array<uint8_t, 16> const key = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    std::array<uint8_t, 8> const iv = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7 };

    std::string encrypted;
    (quark_push_iterator{ int8 | idea(key, cbc(iv, padding_type::pkcs)) / int8 | base16l, std::back_inserter(encrypted) } << "The quick brown fox jumps over the lazy dog"sv).finish();
    // encrypted == "ec426025...7d66e0ef"
    // --8<-- [end:encrypt]
    EXPECT_EQ(encrypted, "ec426025c5d3f192516aa67000470f376b26736e09d8796cfacc51adf77b6ef59b034d642d084bfab68fbb2c7d66e0ef"sv);
}

TEST(AlgorithmExamples, idea_decrypt)
{
    // --8<-- [start:decrypt]
    std::array<uint8_t, 16> const key = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    std::array<uint8_t, 8> const iv = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7 };
    std::array<uint8_t, 48> const data = {
        0xec, 0x42, 0x60, 0x25, 0xc5, 0xd3, 0xf1, 0x92, 0x51, 0x6a, 0xa6, 0x70, 0x00, 0x47, 0x0f, 0x37,
        0x6b, 0x26, 0x73, 0x6e, 0x09, 0xd8, 0x79, 0x6c, 0xfa, 0xcc, 0x51, 0xad, 0xf7, 0x7b, 0x6e, 0xf5,
        0x9b, 0x03, 0x4d, 0x64, 0x2d, 0x08, 0x4b, 0xfa, 0xb6, 0x8f, 0xbb, 0x2c, 0x7d, 0x66, 0xe0, 0xef
    };

    std::string text;
    (quark_push_iterator{ int8 / idea(key, cbc(iv, padding_type::pkcs)) | int8, std::back_inserter(text) } << std::span<uint8_t const>{ data }).finish();
    // text == "The quick brown fox jumps over the lazy dog"
    // --8<-- [end:decrypt]
    EXPECT_EQ(text, "The quick brown fox jumps over the lazy dog"sv);
}

TEST(AlgorithmExamples, idea_block)
{
    // --8<-- [start:block]
    std::array<uint8_t, 16> const key = { 0x00, 0x01, 0x00, 0x02, 0x00, 0x03, 0x00, 0x04, 0x00, 0x05, 0x00, 0x06, 0x00, 0x07, 0x00, 0x08 };
    std::array<uint8_t, 8> const block = { 0x00, 0x00, 0x00, 0x01, 0x00, 0x02, 0x00, 0x03 };

    std::string encrypted;
    (quark_push_iterator{ int8 | idea(key, ecb()) / int8 | base16l, std::back_inserter(encrypted) } << std::span<uint8_t const>{ block }).finish();
    // encrypted == "11fbed2b01986de5"
    // --8<-- [end:block]
    EXPECT_EQ(encrypted, "11fbed2b01986de5"sv);
}

#endif
