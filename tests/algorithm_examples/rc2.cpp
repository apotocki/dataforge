/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/rc2.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/rc2.html), the sections are named by their ids.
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
#include "dataforge/ciphers/rc2.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, rc2_encrypt)
{
    // --8<-- [start:encrypt]
    std::array<uint8_t, 16> const key = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    std::array<uint8_t, 8> const iv = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7 };

    std::string encrypted;
    (quark_push_iterator{ int8 | rc2(key, cbc(iv, padding_type::pkcs)) / int8 | base16l, std::back_inserter(encrypted) } << "The quick brown fox jumps over the lazy dog"sv).finish();
    // encrypted == "ff81e96a...77a65586"
    // --8<-- [end:encrypt]
    EXPECT_EQ(encrypted, "ff81e96adc01545e281f3bd9acaa1919f934002bef10e158dbd688e1b6b4ef99a9e038f3686548e092e2ddef77a65586"sv);
}

TEST(AlgorithmExamples, rc2_decrypt)
{
    // --8<-- [start:decrypt]
    std::array<uint8_t, 16> const key = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    std::array<uint8_t, 8> const iv = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7 };
    std::array<uint8_t, 48> const data = {
        0xff, 0x81, 0xe9, 0x6a, 0xdc, 0x01, 0x54, 0x5e, 0x28, 0x1f, 0x3b, 0xd9, 0xac, 0xaa, 0x19, 0x19,
        0xf9, 0x34, 0x00, 0x2b, 0xef, 0x10, 0xe1, 0x58, 0xdb, 0xd6, 0x88, 0xe1, 0xb6, 0xb4, 0xef, 0x99,
        0xa9, 0xe0, 0x38, 0xf3, 0x68, 0x65, 0x48, 0xe0, 0x92, 0xe2, 0xdd, 0xef, 0x77, 0xa6, 0x55, 0x86
    };

    std::string text;
    (quark_push_iterator{ int8 / rc2(key, cbc(iv, padding_type::pkcs)) | int8, std::back_inserter(text) } << std::span<uint8_t const>{ data }).finish();
    // text == "The quick brown fox jumps over the lazy dog"
    // --8<-- [end:decrypt]
    EXPECT_EQ(text, "The quick brown fox jumps over the lazy dog"sv);
}

TEST(AlgorithmExamples, rc2_block)
{
    // --8<-- [start:block]
    std::array<uint8_t, 16> const key = { 0x88, 0xbc, 0xa9, 0x0e, 0x90, 0x87, 0x5a, 0x7f, 0x0f, 0x79, 0xc3, 0x84, 0x62, 0x7b, 0xaf, 0xb2 };
    std::array<uint8_t, 8> const block = { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };

    std::string encrypted;
    (quark_push_iterator{ int8 | rc2(key, ecb()) / int8 | base16l, std::back_inserter(encrypted) } << std::span<uint8_t const>{ block }).finish();
    // encrypted == "2269552ab0f85ca6"
    // --8<-- [end:block]
    EXPECT_EQ(encrypted, "2269552ab0f85ca6"sv);
}

#endif
