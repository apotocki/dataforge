/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/cast5.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/cast5.html), the sections are named by their ids.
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
#include "dataforge/ciphers/cast5.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, cast5_encrypt)
{
    // --8<-- [start:encrypt]
    std::array<uint8_t, 16> const key = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    std::array<uint8_t, 8> const iv = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7 };

    std::string encrypted;
    (quark_push_iterator{ int8 | cast5(key, cbc(iv, padding_type::pkcs)) / int8 | base16l, std::back_inserter(encrypted) } << "The quick brown fox jumps over the lazy dog"sv).finish();
    // encrypted == "ea0dc07e...fe7404cd"
    // --8<-- [end:encrypt]
    EXPECT_EQ(encrypted, "ea0dc07e1d1417f8ebef014685394c281b55fd9b1fdd2ae6fadde304d6f2b257244deecf021d3a506281ef3ffe7404cd"sv);
}

TEST(AlgorithmExamples, cast5_decrypt)
{
    // --8<-- [start:decrypt]
    std::array<uint8_t, 16> const key = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    std::array<uint8_t, 8> const iv = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7 };
    std::array<uint8_t, 48> const data = {
        0xea, 0x0d, 0xc0, 0x7e, 0x1d, 0x14, 0x17, 0xf8, 0xeb, 0xef, 0x01, 0x46, 0x85, 0x39, 0x4c, 0x28,
        0x1b, 0x55, 0xfd, 0x9b, 0x1f, 0xdd, 0x2a, 0xe6, 0xfa, 0xdd, 0xe3, 0x04, 0xd6, 0xf2, 0xb2, 0x57,
        0x24, 0x4d, 0xee, 0xcf, 0x02, 0x1d, 0x3a, 0x50, 0x62, 0x81, 0xef, 0x3f, 0xfe, 0x74, 0x04, 0xcd
    };

    std::string text;
    (quark_push_iterator{ int8 / cast5(key, cbc(iv, padding_type::pkcs)) | int8, std::back_inserter(text) } << std::span<uint8_t const>{ data }).finish();
    // text == "The quick brown fox jumps over the lazy dog"
    // --8<-- [end:decrypt]
    EXPECT_EQ(text, "The quick brown fox jumps over the lazy dog"sv);
}

TEST(AlgorithmExamples, cast5_block)
{
    // --8<-- [start:block]
    std::array<uint8_t, 16> const key = { 0x01, 0x23, 0x45, 0x67, 0x12, 0x34, 0x56, 0x78, 0x23, 0x45, 0x67, 0x89, 0x34, 0x56, 0x78, 0x9a };
    std::array<uint8_t, 8> const block = { 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef };

    std::string encrypted;
    (quark_push_iterator{ int8 | cast5(key, ecb()) / int8 | base16l, std::back_inserter(encrypted) } << std::span<uint8_t const>{ block }).finish();
    // encrypted == "238b4fe5847e44b2"
    // --8<-- [end:block]
    EXPECT_EQ(encrypted, "238b4fe5847e44b2"sv);
}

#endif
