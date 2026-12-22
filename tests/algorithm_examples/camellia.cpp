/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/camellia.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/camellia.html), the sections are named by their ids.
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
#include "dataforge/ciphers/camellia.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, camellia_encrypt)
{
    // --8<-- [start:encrypt]
    std::array<uint8_t, 32> const key = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
    };
    std::array<uint8_t, 16> const iv = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff };

    std::string encrypted;
    (quark_push_iterator{ int8 | camellia(key, cbc(iv, padding_type::pkcs)) / int8 | base16l, std::back_inserter(encrypted) } << "The quick brown fox jumps over the lazy dog"sv).finish();
    // encrypted == "eeabd9a5...4a0a0284"
    // --8<-- [end:encrypt]
    EXPECT_EQ(encrypted, "eeabd9a54a2561d9b142c6627fc31ada5a61abe767e0dcdf5f444b5280fefa49f9c83b825414b533114966cf4a0a0284"sv);
}

TEST(AlgorithmExamples, camellia_decrypt)
{
    // --8<-- [start:decrypt]
    std::array<uint8_t, 32> const key = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
    };
    std::array<uint8_t, 16> const iv = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff };
    std::array<uint8_t, 48> const data = {
        0xee, 0xab, 0xd9, 0xa5, 0x4a, 0x25, 0x61, 0xd9, 0xb1, 0x42, 0xc6, 0x62, 0x7f, 0xc3, 0x1a, 0xda,
        0x5a, 0x61, 0xab, 0xe7, 0x67, 0xe0, 0xdc, 0xdf, 0x5f, 0x44, 0x4b, 0x52, 0x80, 0xfe, 0xfa, 0x49,
        0xf9, 0xc8, 0x3b, 0x82, 0x54, 0x14, 0xb5, 0x33, 0x11, 0x49, 0x66, 0xcf, 0x4a, 0x0a, 0x02, 0x84
    };

    std::string text;
    (quark_push_iterator{ int8 / camellia(key, cbc(iv, padding_type::pkcs)) | int8, std::back_inserter(text) } << std::span<uint8_t const>{ data }).finish();
    // text == "The quick brown fox jumps over the lazy dog"
    // --8<-- [end:decrypt]
    EXPECT_EQ(text, "The quick brown fox jumps over the lazy dog"sv);
}

TEST(AlgorithmExamples, camellia_block)
{
    // --8<-- [start:block]
    std::array<uint8_t, 32> const key = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff
    };
    std::array<uint8_t, 16> const block = { 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10 };

    std::string encrypted;
    (quark_push_iterator{ int8 | camellia(key, ecb()) / int8 | base16l, std::back_inserter(encrypted) } << std::span<uint8_t const>{ block }).finish();
    // encrypted == "9acc237dff16d76c20ef7c919e3a7509"
    // --8<-- [end:block]
    EXPECT_EQ(encrypted, "9acc237dff16d76c20ef7c919e3a7509"sv);
}

#endif
