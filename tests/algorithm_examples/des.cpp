/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/des.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/des.html), the sections are named by their ids.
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

TEST(AlgorithmExamples, des_encrypt)
{
    // --8<-- [start:encrypt]
    std::array<uint8_t, 8> const key = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07 };
    std::array<uint8_t, 8> const iv = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7 };

    std::string encrypted;
    (quark_push_iterator{ int8 | des(1, key, cbc(iv, padding_type::pkcs)) / int8 | base16l, std::back_inserter(encrypted) } << "The quick brown fox jumps over the lazy dog"sv).finish();
    // encrypted == "36d1ba32...d0062692"
    // --8<-- [end:encrypt]
    EXPECT_EQ(encrypted, "36d1ba32e53e96cd5febf575aa7f2a43fab12c62e3baba72922b872d99d3a3494dabd10c0705029ac2d33120d0062692"sv);
}

TEST(AlgorithmExamples, des_decrypt)
{
    // --8<-- [start:decrypt]
    std::array<uint8_t, 8> const key = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07 };
    std::array<uint8_t, 8> const iv = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7 };
    std::array<uint8_t, 48> const data = {
        0x36, 0xd1, 0xba, 0x32, 0xe5, 0x3e, 0x96, 0xcd, 0x5f, 0xeb, 0xf5, 0x75, 0xaa, 0x7f, 0x2a, 0x43,
        0xfa, 0xb1, 0x2c, 0x62, 0xe3, 0xba, 0xba, 0x72, 0x92, 0x2b, 0x87, 0x2d, 0x99, 0xd3, 0xa3, 0x49,
        0x4d, 0xab, 0xd1, 0x0c, 0x07, 0x05, 0x02, 0x9a, 0xc2, 0xd3, 0x31, 0x20, 0xd0, 0x06, 0x26, 0x92
    };

    std::string text;
    (quark_push_iterator{ int8 / des(1, key, cbc(iv, padding_type::pkcs)) | int8, std::back_inserter(text) } << std::span<uint8_t const>{ data }).finish();
    // text == "The quick brown fox jumps over the lazy dog"
    // --8<-- [end:decrypt]
    EXPECT_EQ(text, "The quick brown fox jumps over the lazy dog"sv);
}

TEST(AlgorithmExamples, des_block)
{
    // --8<-- [start:block]
    std::array<uint8_t, 8> const key = { 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef };

    std::string encrypted;
    (quark_push_iterator{ int8 | des(1, key, ecb()) / int8 | base16l, std::back_inserter(encrypted) } << "Now is t"sv).finish();
    // encrypted == "3fa40e8a984d4815"
    // --8<-- [end:block]
    EXPECT_EQ(encrypted, "3fa40e8a984d4815"sv);
}

#endif
