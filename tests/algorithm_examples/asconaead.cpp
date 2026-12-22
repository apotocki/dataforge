/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/asconaead.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/asconaead.html), the sections are named by their ids.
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
#include "dataforge/ciphers/ascon.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, asconaead_encrypt)
{
    // --8<-- [start:encrypt]
    std::array<uint8_t, 16> const key = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    std::array<uint8_t, 16> const nonce = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff };

    std::string encrypted;
    (quark_push_iterator{ int8 | ascon_aead128(key, nonce) / int8 | base16l, std::back_inserter(encrypted) } << "The quick brown fox jumps over the lazy dog"sv).finish();
    // encrypted == "928f3006...9c419889"
    // --8<-- [end:encrypt]
    EXPECT_EQ(encrypted, "928f300645c888593b7addcee6fc1428baac05e0c2ddc3862c951c7aa9ca3871c207953ebbf0d1050fe7251680d500a1c0192c8b6774a39c419889"sv);
}

TEST(AlgorithmExamples, asconaead_decrypt)
{
    // --8<-- [start:decrypt]
    std::array<uint8_t, 16> const key = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    std::array<uint8_t, 16> const nonce = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff };
    std::array<uint8_t, 59> const data = {
        0x92, 0x8f, 0x30, 0x06, 0x45, 0xc8, 0x88, 0x59, 0x3b, 0x7a, 0xdd, 0xce, 0xe6, 0xfc, 0x14, 0x28,
        0xba, 0xac, 0x05, 0xe0, 0xc2, 0xdd, 0xc3, 0x86, 0x2c, 0x95, 0x1c, 0x7a, 0xa9, 0xca, 0x38, 0x71,
        0xc2, 0x07, 0x95, 0x3e, 0xbb, 0xf0, 0xd1, 0x05, 0x0f, 0xe7, 0x25, 0x16, 0x80, 0xd5, 0x00, 0xa1,
        0xc0, 0x19, 0x2c, 0x8b, 0x67, 0x74, 0xa3, 0x9c, 0x41, 0x98, 0x89
    };

    std::string text;
    (quark_push_iterator{ int8 / ascon_aead128(key, nonce) | int8, std::back_inserter(text) } << std::span<uint8_t const>{ data }).finish();
    // text == "The quick brown fox jumps over the lazy dog"
    // --8<-- [end:decrypt]
    EXPECT_EQ(text, "The quick brown fox jumps over the lazy dog"sv);
}

TEST(AlgorithmExamples, asconaead_known)
{
    // --8<-- [start:known]
    std::array<uint8_t, 16> const key = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    std::array<uint8_t, 16> const nonce = { 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f };
    std::array<uint8_t, 16> const data = { 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f };

    std::string encrypted;
    (quark_push_iterator{ int8 | ascon_aead128(key, nonce) / int8 | base16l, std::back_inserter(encrypted) } << std::span<uint8_t const>{ data }).finish();
    // encrypted == "e8c3deee...d46d27a7"
    // --8<-- [end:known]
    EXPECT_EQ(encrypted, "e8c3deee246cc5eae3e872313897a2bb9eaa915c9dd3245d77048f24d46d27a7"sv);
}

TEST(AlgorithmExamples, asconaead_aead)
{
    // --8<-- [start:aead]
    std::array<uint8_t, 16> const key = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    std::array<uint8_t, 16> const nonce = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff };

    std::string encrypted;
    (quark_push_iterator{ int8 | ascon_aead128(key, nonce, "Invoice 42"sv) / int8 | base16l, std::back_inserter(encrypted) } << "The quick brown fox jumps over the lazy dog"sv).finish();
    // encrypted == "0e2e8234...b31ee7e5"
    // --8<-- [end:aead]
    EXPECT_EQ(encrypted, "0e2e8234f84966d4df7e911876cb8720072dd3921ad0a841408f5a6c24ac6751ce1ac187a87572d8afee164115b9a9c3cc10740f40d905b31ee7e5"sv);
}

#endif
