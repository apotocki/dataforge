/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/hc.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/hc.html), the sections are named by their ids.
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
#include "dataforge/ciphers/hc.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, hc_encrypt)
{
    // --8<-- [start:encrypt]
    std::array<uint8_t, 16> const key = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    std::array<uint8_t, 16> const iv = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff };

    std::string encrypted;
    (quark_push_iterator{ int8 | hc128(key, iv) / int8 | base16l, std::back_inserter(encrypted) } << "The quick brown fox jumps over the lazy dog"sv).finish();
    // encrypted == "2545ede0...e0b04a0f"
    // --8<-- [end:encrypt]
    EXPECT_EQ(encrypted, "2545ede0bd711c7939e69ede6b7bec1a3245365c2c3bad03552745c3eeb1ba7b044cea5fc8c756e0b04a0f"sv);
}

TEST(AlgorithmExamples, hc_decrypt)
{
    // --8<-- [start:decrypt]
    std::array<uint8_t, 16> const key = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    std::array<uint8_t, 16> const iv = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff };
    std::array<uint8_t, 43> const data = {
        0x25, 0x45, 0xed, 0xe0, 0xbd, 0x71, 0x1c, 0x79, 0x39, 0xe6, 0x9e, 0xde, 0x6b, 0x7b, 0xec, 0x1a,
        0x32, 0x45, 0x36, 0x5c, 0x2c, 0x3b, 0xad, 0x03, 0x55, 0x27, 0x45, 0xc3, 0xee, 0xb1, 0xba, 0x7b,
        0x04, 0x4c, 0xea, 0x5f, 0xc8, 0xc7, 0x56, 0xe0, 0xb0, 0x4a, 0x0f
    };

    std::string text;
    (quark_push_iterator{ int8 / hc128(key, iv) | int8, std::back_inserter(text) } << std::span<uint8_t const>{ data }).finish();
    // text == "The quick brown fox jumps over the lazy dog"
    // --8<-- [end:decrypt]
    EXPECT_EQ(text, "The quick brown fox jumps over the lazy dog"sv);
}

TEST(AlgorithmExamples, hc_known)
{
    // --8<-- [start:known]
    std::array<uint8_t, 16> const key{};
    std::array<uint8_t, 16> const iv{};
    std::array<uint8_t, 16> const data{};

    std::string encrypted;
    (quark_push_iterator{ int8 | hc128(key, iv) / int8 | base16l, std::back_inserter(encrypted) } << std::span<uint8_t const>{ data }).finish();
    // encrypted == "82001573a003fd3b7fd72ffb0eaf63aa"
    // --8<-- [end:known]
    EXPECT_EQ(encrypted, "82001573a003fd3b7fd72ffb0eaf63aa"sv);
}

TEST(AlgorithmExamples, hc_hc256)
{
    // --8<-- [start:hc256]
    std::array<uint8_t, 32> const key = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
    };
    std::array<uint8_t, 32> const iv = {
        0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff,
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
    };

    std::string encrypted;
    (quark_push_iterator{ int8 | hc256(key, iv) / int8 | base16l, std::back_inserter(encrypted) } << "The quick brown fox jumps over the lazy dog"sv).finish();
    // encrypted == "1649234c...1668d92f"
    // --8<-- [end:hc256]
    EXPECT_EQ(encrypted, "1649234c3133f0d19b13705107198ad45ee7b2dd1cca9d2f62f7f466fffca3a0f7528d92f4c4e31668d92f"sv);
}

#endif
