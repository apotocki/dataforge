/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/sm4.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/sm4.html), the sections are named by their ids.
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
#include "dataforge/ciphers/sm4.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, sm4_encrypt)
{
    // --8<-- [start:encrypt]
    std::array<uint8_t, 16> const key = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    std::array<uint8_t, 16> const iv = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff };

    std::string encrypted;
    (quark_push_iterator{ int8 | sm4(key, cbc(iv, padding_type::pkcs)) / int8 | base16l, std::back_inserter(encrypted) } << "The quick brown fox jumps over the lazy dog"sv).finish();
    // encrypted == "142f95a4...2f7904fa"
    // --8<-- [end:encrypt]
    EXPECT_EQ(encrypted, "142f95a41a897ebeb9d831fc36b8ca6c148e3ee8c8dac5da86962010db95015ccd815d2dbe824095063b39ba2f7904fa"sv);
}

TEST(AlgorithmExamples, sm4_decrypt)
{
    // --8<-- [start:decrypt]
    std::array<uint8_t, 16> const key = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    std::array<uint8_t, 16> const iv = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff };
    std::array<uint8_t, 48> const data = {
        0x14, 0x2f, 0x95, 0xa4, 0x1a, 0x89, 0x7e, 0xbe, 0xb9, 0xd8, 0x31, 0xfc, 0x36, 0xb8, 0xca, 0x6c,
        0x14, 0x8e, 0x3e, 0xe8, 0xc8, 0xda, 0xc5, 0xda, 0x86, 0x96, 0x20, 0x10, 0xdb, 0x95, 0x01, 0x5c,
        0xcd, 0x81, 0x5d, 0x2d, 0xbe, 0x82, 0x40, 0x95, 0x06, 0x3b, 0x39, 0xba, 0x2f, 0x79, 0x04, 0xfa
    };

    std::string text;
    (quark_push_iterator{ int8 / sm4(key, cbc(iv, padding_type::pkcs)) | int8, std::back_inserter(text) } << std::span<uint8_t const>{ data }).finish();
    // text == "The quick brown fox jumps over the lazy dog"
    // --8<-- [end:decrypt]
    EXPECT_EQ(text, "The quick brown fox jumps over the lazy dog"sv);
}

TEST(AlgorithmExamples, sm4_block)
{
    // --8<-- [start:block]
    std::array<uint8_t, 16> const key = { 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10 };
    std::array<uint8_t, 16> const block = { 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10 };

    std::string encrypted;
    (quark_push_iterator{ int8 | sm4(key, ecb()) / int8 | base16l, std::back_inserter(encrypted) } << std::span<uint8_t const>{ block }).finish();
    // encrypted == "681edf34d206965e86b3e94f536e4246"
    // --8<-- [end:block]
    EXPECT_EQ(encrypted, "681edf34d206965e86b3e94f536e4246"sv);
}

TEST(AlgorithmExamples, sm4_gcm)
{
    // --8<-- [start:gcm]
    std::array<uint8_t, 16> const key = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    std::array<uint8_t, 12> const iv = { 0xca, 0xfe, 0xba, 0xbe, 0xfa, 0xce, 0xdb, 0xad, 0xde, 0xca, 0xf8, 0x88 };
    std::string_view const aad = "Invoice 42"sv;

    std::string encrypted;
    (quark_push_iterator{ int8 | sm4(key, gcm(iv, aad)) / int8 | base16l, std::back_inserter(encrypted) } << "The quick brown fox jumps over the lazy dog"sv).finish();
    // encrypted == "03f72aa6...cbf587bb"
    // --8<-- [end:gcm]
    EXPECT_EQ(encrypted, "03f72aa6de7aa77212f3962177b977c652cb70e0d0abb9368ba47646e0a90284b7b924bd839394dd8cdb76b4b3e6abc52feaf9ee6c1153cbf587bb"sv);
}

#endif
