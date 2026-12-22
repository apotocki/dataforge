/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/skipjack.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/skipjack.html), the sections are named by their ids.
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
#include "dataforge/ciphers/skipjack.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, skipjack_encrypt)
{
    // --8<-- [start:encrypt]
    std::array<uint8_t, 10> const key = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09 };
    std::array<uint8_t, 8> const iv = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7 };

    std::string encrypted;
    (quark_push_iterator{ int8 | skipjack(key, cbc(iv, padding_type::pkcs)) / int8 | base16l, std::back_inserter(encrypted) } << "The quick brown fox jumps over the lazy dog"sv).finish();
    // encrypted == "3ff89d5b...17882881"
    // --8<-- [end:encrypt]
    EXPECT_EQ(encrypted, "3ff89d5be5f924f193d3fe55151357638c1b6400855daf7afe78e8045c21217da8c056e857f365f1809b150617882881"sv);
}

TEST(AlgorithmExamples, skipjack_decrypt)
{
    // --8<-- [start:decrypt]
    std::array<uint8_t, 10> const key = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09 };
    std::array<uint8_t, 8> const iv = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7 };
    std::array<uint8_t, 48> const data = {
        0x3f, 0xf8, 0x9d, 0x5b, 0xe5, 0xf9, 0x24, 0xf1, 0x93, 0xd3, 0xfe, 0x55, 0x15, 0x13, 0x57, 0x63,
        0x8c, 0x1b, 0x64, 0x00, 0x85, 0x5d, 0xaf, 0x7a, 0xfe, 0x78, 0xe8, 0x04, 0x5c, 0x21, 0x21, 0x7d,
        0xa8, 0xc0, 0x56, 0xe8, 0x57, 0xf3, 0x65, 0xf1, 0x80, 0x9b, 0x15, 0x06, 0x17, 0x88, 0x28, 0x81
    };

    std::string text;
    (quark_push_iterator{ int8 / skipjack(key, cbc(iv, padding_type::pkcs)) | int8, std::back_inserter(text) } << std::span<uint8_t const>{ data }).finish();
    // text == "The quick brown fox jumps over the lazy dog"
    // --8<-- [end:decrypt]
    EXPECT_EQ(text, "The quick brown fox jumps over the lazy dog"sv);
}

TEST(AlgorithmExamples, skipjack_block)
{
    // --8<-- [start:block]
    std::array<uint8_t, 10> const key = { 0x00, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11 };
    std::array<uint8_t, 8> const block = { 0x33, 0x22, 0x11, 0x00, 0xdd, 0xcc, 0xbb, 0xaa };

    std::string encrypted;
    (quark_push_iterator{ int8 | skipjack(key, ecb()) / int8 | base16l, std::back_inserter(encrypted) } << std::span<uint8_t const>{ block }).finish();
    // encrypted == "2587cae27a12d300"
    // --8<-- [end:block]
    EXPECT_EQ(encrypted, "2587cae27a12d300"sv);
}

#endif
