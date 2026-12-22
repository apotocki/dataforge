/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/rc5.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/rc5.html), the sections are named by their ids.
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
#include "dataforge/ciphers/rc5.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, rc5_encrypt)
{
    // --8<-- [start:encrypt]
    std::array<uint8_t, 16> const key = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    std::array<uint8_t, 8> const iv = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7 };

    std::string encrypted;
    (quark_push_iterator{ int8 | rc5<32>(12, key, cbc(iv, padding_type::pkcs)) / int8 | base16l, std::back_inserter(encrypted) } << "The quick brown fox jumps over the lazy dog"sv).finish();
    // encrypted == "2efbadd6...cd591f22"
    // --8<-- [end:encrypt]
    EXPECT_EQ(encrypted, "2efbadd62a3360b7cf052fd7b5aed0f21455849ef3e2d90915f5732688b915a5942228eb8c609033f3fc10abcd591f22"sv);
}

TEST(AlgorithmExamples, rc5_decrypt)
{
    // --8<-- [start:decrypt]
    std::array<uint8_t, 16> const key = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    std::array<uint8_t, 8> const iv = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7 };
    std::array<uint8_t, 48> const data = {
        0x2e, 0xfb, 0xad, 0xd6, 0x2a, 0x33, 0x60, 0xb7, 0xcf, 0x05, 0x2f, 0xd7, 0xb5, 0xae, 0xd0, 0xf2,
        0x14, 0x55, 0x84, 0x9e, 0xf3, 0xe2, 0xd9, 0x09, 0x15, 0xf5, 0x73, 0x26, 0x88, 0xb9, 0x15, 0xa5,
        0x94, 0x22, 0x28, 0xeb, 0x8c, 0x60, 0x90, 0x33, 0xf3, 0xfc, 0x10, 0xab, 0xcd, 0x59, 0x1f, 0x22
    };

    std::string text;
    (quark_push_iterator{ int8 / rc5<32>(12, key, cbc(iv, padding_type::pkcs)) | int8, std::back_inserter(text) } << std::span<uint8_t const>{ data }).finish();
    // text == "The quick brown fox jumps over the lazy dog"
    // --8<-- [end:decrypt]
    EXPECT_EQ(text, "The quick brown fox jumps over the lazy dog"sv);
}

TEST(AlgorithmExamples, rc5_block)
{
    // --8<-- [start:block]
    std::array<uint8_t, 16> const key = { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    std::array<uint8_t, 8> const block = { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };

    std::string encrypted;
    (quark_push_iterator{ int8 | rc5<32>(12, key, ecb()) / int8 | base16l, std::back_inserter(encrypted) } << std::span<uint8_t const>{ block }).finish();
    // encrypted == "21a5dbee154b8f6d"
    // --8<-- [end:block]
    EXPECT_EQ(encrypted, "21a5dbee154b8f6d"sv);
}

#endif
