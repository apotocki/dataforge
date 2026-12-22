/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/safer.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/safer.html), the sections are named by their ids.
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
#include "dataforge/ciphers/safer.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, safer_encrypt)
{
    // --8<-- [start:encrypt]
    std::array<uint8_t, 16> const key = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    std::array<uint8_t, 8> const iv = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7 };

    std::string encrypted;
    (quark_push_iterator{ int8 | safer_sk(key, cbc(iv, padding_type::pkcs)) / int8 | base16l, std::back_inserter(encrypted) } << "The quick brown fox jumps over the lazy dog"sv).finish();
    // encrypted == "c4c1e6f7...f5d55851"
    // --8<-- [end:encrypt]
    EXPECT_EQ(encrypted, "c4c1e6f702edece52c128ce9cf7b40eb0d1742abdfd2026b13fa45545824ac49663f965b64599baebd484b69f5d55851"sv);
}

TEST(AlgorithmExamples, safer_decrypt)
{
    // --8<-- [start:decrypt]
    std::array<uint8_t, 16> const key = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    std::array<uint8_t, 8> const iv = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7 };
    std::array<uint8_t, 48> const data = {
        0xc4, 0xc1, 0xe6, 0xf7, 0x02, 0xed, 0xec, 0xe5, 0x2c, 0x12, 0x8c, 0xe9, 0xcf, 0x7b, 0x40, 0xeb,
        0x0d, 0x17, 0x42, 0xab, 0xdf, 0xd2, 0x02, 0x6b, 0x13, 0xfa, 0x45, 0x54, 0x58, 0x24, 0xac, 0x49,
        0x66, 0x3f, 0x96, 0x5b, 0x64, 0x59, 0x9b, 0xae, 0xbd, 0x48, 0x4b, 0x69, 0xf5, 0xd5, 0x58, 0x51
    };

    std::string text;
    (quark_push_iterator{ int8 / safer_sk(key, cbc(iv, padding_type::pkcs)) | int8, std::back_inserter(text) } << std::span<uint8_t const>{ data }).finish();
    // text == "The quick brown fox jumps over the lazy dog"
    // --8<-- [end:decrypt]
    EXPECT_EQ(text, "The quick brown fox jumps over the lazy dog"sv);
}

TEST(AlgorithmExamples, safer_block)
{
    // --8<-- [start:block]
    std::array<uint8_t, 16> const key = { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    std::array<uint8_t, 8> const block = { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };

    std::string encrypted;
    (quark_push_iterator{ int8 | safer_sk(key, ecb()) / int8 | base16l, std::back_inserter(encrypted) } << std::span<uint8_t const>{ block }).finish();
    // encrypted == "ff7811e4b3a72e71"
    // --8<-- [end:block]
    EXPECT_EQ(encrypted, "ff7811e4b3a72e71"sv);
}

#endif
