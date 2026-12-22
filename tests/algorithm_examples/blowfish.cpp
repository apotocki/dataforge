/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/blowfish.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/blowfish.html), the sections are named by their ids.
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
#include "dataforge/ciphers/blowfish.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, blowfish_encrypt)
{
    // --8<-- [start:encrypt]
    std::array<uint8_t, 16> const key = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    std::array<uint8_t, 8> const iv = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7 };

    std::string encrypted;
    (quark_push_iterator{ int8 | blowfish(false, key, cbc(iv, padding_type::pkcs)) / int8 | base16l, std::back_inserter(encrypted) } << "The quick brown fox jumps over the lazy dog"sv).finish();
    // encrypted == "ba92056e...e0876f4f"
    // --8<-- [end:encrypt]
    EXPECT_EQ(encrypted, "ba92056e30a9ce069074fb919c5b2375ccdabdcea838cdfff3fdfd645599007f985a3dadf19a19bfce834621e0876f4f"sv);
}

TEST(AlgorithmExamples, blowfish_decrypt)
{
    // --8<-- [start:decrypt]
    std::array<uint8_t, 16> const key = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    std::array<uint8_t, 8> const iv = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7 };
    std::array<uint8_t, 48> const data = {
        0xba, 0x92, 0x05, 0x6e, 0x30, 0xa9, 0xce, 0x06, 0x90, 0x74, 0xfb, 0x91, 0x9c, 0x5b, 0x23, 0x75,
        0xcc, 0xda, 0xbd, 0xce, 0xa8, 0x38, 0xcd, 0xff, 0xf3, 0xfd, 0xfd, 0x64, 0x55, 0x99, 0x00, 0x7f,
        0x98, 0x5a, 0x3d, 0xad, 0xf1, 0x9a, 0x19, 0xbf, 0xce, 0x83, 0x46, 0x21, 0xe0, 0x87, 0x6f, 0x4f
    };

    std::string text;
    (quark_push_iterator{ int8 / blowfish(false, key, cbc(iv, padding_type::pkcs)) | int8, std::back_inserter(text) } << std::span<uint8_t const>{ data }).finish();
    // text == "The quick brown fox jumps over the lazy dog"
    // --8<-- [end:decrypt]
    EXPECT_EQ(text, "The quick brown fox jumps over the lazy dog"sv);
}

TEST(AlgorithmExamples, blowfish_block)
{
    // --8<-- [start:block]
    std::array<uint8_t, 8> const key = { 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef };
    std::array<uint8_t, 8> const block = { 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11 };

    std::string encrypted;
    (quark_push_iterator{ int8 | blowfish(false, key, ecb()) / int8 | base16l, std::back_inserter(encrypted) } << std::span<uint8_t const>{ block }).finish();
    // encrypted == "61f9c3802281b096"
    // --8<-- [end:block]
    EXPECT_EQ(encrypted, "61f9c3802281b096"sv);
}

#endif
