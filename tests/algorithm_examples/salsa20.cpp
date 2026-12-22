/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/salsa20.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/salsa20.html), the sections are named by their ids.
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
#include "dataforge/ciphers/salsa20.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, salsa20_encrypt)
{
    // --8<-- [start:encrypt]
    std::array<uint8_t, 32> const key = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
    };
    std::array<uint8_t, 8> const nonce = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7 };

    std::string encrypted;
    (quark_push_iterator{ int8 | salsa20(key, nonce) / int8 | base16l, std::back_inserter(encrypted) } << "The quick brown fox jumps over the lazy dog"sv).finish();
    // encrypted == "fb8e8be4...68861f76"
    // --8<-- [end:encrypt]
    EXPECT_EQ(encrypted, "fb8e8be4cd7c288e0304d2b277c57ae4536397fdb9cb0d46fcc684c31c8b491a292c5ab20c739d68861f76"sv);
}

TEST(AlgorithmExamples, salsa20_decrypt)
{
    // --8<-- [start:decrypt]
    std::array<uint8_t, 32> const key = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
    };
    std::array<uint8_t, 8> const nonce = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7 };
    std::array<uint8_t, 43> const data = {
        0xfb, 0x8e, 0x8b, 0xe4, 0xcd, 0x7c, 0x28, 0x8e, 0x03, 0x04, 0xd2, 0xb2, 0x77, 0xc5, 0x7a, 0xe4,
        0x53, 0x63, 0x97, 0xfd, 0xb9, 0xcb, 0x0d, 0x46, 0xfc, 0xc6, 0x84, 0xc3, 0x1c, 0x8b, 0x49, 0x1a,
        0x29, 0x2c, 0x5a, 0xb2, 0x0c, 0x73, 0x9d, 0x68, 0x86, 0x1f, 0x76
    };

    std::string text;
    (quark_push_iterator{ int8 / salsa20(key, nonce) | int8, std::back_inserter(text) } << std::span<uint8_t const>{ data }).finish();
    // text == "The quick brown fox jumps over the lazy dog"
    // --8<-- [end:decrypt]
    EXPECT_EQ(text, "The quick brown fox jumps over the lazy dog"sv);
}

TEST(AlgorithmExamples, salsa20_known)
{
    // --8<-- [start:known]
    std::array<uint8_t, 32> const key = {
        0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    };
    std::array<uint8_t, 8> const nonce{};
    std::array<uint8_t, 16> const data{};

    std::string encrypted;
    (quark_push_iterator{ int8 | salsa20(key, nonce) / int8 | base16l, std::back_inserter(encrypted) } << std::span<uint8_t const>{ data }).finish();
    // encrypted == "e3be8fdd8beca2e3ea8ef9475b29a6e7"
    // --8<-- [end:known]
    EXPECT_EQ(encrypted, "e3be8fdd8beca2e3ea8ef9475b29a6e7"sv);
}

TEST(AlgorithmExamples, salsa20_xsalsa)
{
    // --8<-- [start:xsalsa]
    std::array<uint8_t, 32> const key = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
    };
    std::array<uint8_t, 24> const nonce = {
        0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff,
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07
    };

    std::string encrypted;
    (quark_push_iterator{ int8 | xsalsa20(key, nonce) / int8 | base16l, std::back_inserter(encrypted) } << "The quick brown fox jumps over the lazy dog"sv).finish();
    // encrypted == "adbece5f...93141ca1"
    // --8<-- [end:xsalsa]
    EXPECT_EQ(encrypted, "adbece5fa82c6c0e7300c50c7baad0aed9edd9ce1f2ddc936c3c7c1e8a990e9e6f581a1ea454dc93141ca1"sv);
}

#endif
