/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/desx.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/desx.html), the sections are named by their ids.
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
#include "dataforge/ciphers/desx.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, desx_encrypt)
{
    // --8<-- [start:encrypt]
    std::array<uint8_t, 24> const key = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17
    };
    std::array<uint8_t, 8> const iv = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7 };

    std::string encrypted;
    (quark_push_iterator{ int8 | desx(key, cbc(iv, padding_type::pkcs)) / int8 | base16l, std::back_inserter(encrypted) } << "The quick brown fox jumps over the lazy dog"sv).finish();
    // encrypted == "0b390071...0da7dc4e"
    // --8<-- [end:encrypt]
    EXPECT_EQ(encrypted, "0b39007131896cad4e3c47c7df9d44de73689534dc9c5f01e50e0fcb27899e424c704320c5d57fe0a67e3a940da7dc4e"sv);
}

TEST(AlgorithmExamples, desx_decrypt)
{
    // --8<-- [start:decrypt]
    std::array<uint8_t, 24> const key = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17
    };
    std::array<uint8_t, 8> const iv = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7 };
    std::array<uint8_t, 48> const data = {
        0x0b, 0x39, 0x00, 0x71, 0x31, 0x89, 0x6c, 0xad, 0x4e, 0x3c, 0x47, 0xc7, 0xdf, 0x9d, 0x44, 0xde,
        0x73, 0x68, 0x95, 0x34, 0xdc, 0x9c, 0x5f, 0x01, 0xe5, 0x0e, 0x0f, 0xcb, 0x27, 0x89, 0x9e, 0x42,
        0x4c, 0x70, 0x43, 0x20, 0xc5, 0xd5, 0x7f, 0xe0, 0xa6, 0x7e, 0x3a, 0x94, 0x0d, 0xa7, 0xdc, 0x4e
    };

    std::string text;
    (quark_push_iterator{ int8 / desx(key, cbc(iv, padding_type::pkcs)) | int8, std::back_inserter(text) } << std::span<uint8_t const>{ data }).finish();
    // text == "The quick brown fox jumps over the lazy dog"
    // --8<-- [end:decrypt]
    EXPECT_EQ(text, "The quick brown fox jumps over the lazy dog"sv);
}

TEST(AlgorithmExamples, desx_block)
{
    // --8<-- [start:block]
    std::array<uint8_t, 24> const key = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    };

    std::string encrypted;
    (quark_push_iterator{ int8 | desx(key, ecb()) / int8 | base16l, std::back_inserter(encrypted) } << "Now is t"sv).finish();
    // encrypted == "3fa40e8a984d4815"
    // --8<-- [end:block]
    EXPECT_EQ(encrypted, "3fa40e8a984d4815"sv);
}

#endif
