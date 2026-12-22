/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/zuc.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/zuc.html), the sections are named by their ids.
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
#include "dataforge/ciphers/zuc.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, zuc_encrypt)
{
    // --8<-- [start:encrypt]
    std::array<uint8_t, 16> const key = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    std::array<uint8_t, 16> const iv = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff };

    std::string encrypted;
    (quark_push_iterator{ int8 | zuc(key, iv) / int8 | base16l, std::back_inserter(encrypted) } << "The quick brown fox jumps over the lazy dog"sv).finish();
    // encrypted == "9b3ce40a...f2cf3aea"
    // --8<-- [end:encrypt]
    EXPECT_EQ(encrypted, "9b3ce40afe1675fec97e9f99afb0b9bb101eb30433e08414cf8356b5a53bfce3879d6ad64de3a4f2cf3aea"sv);
}

TEST(AlgorithmExamples, zuc_decrypt)
{
    // --8<-- [start:decrypt]
    std::array<uint8_t, 16> const key = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    std::array<uint8_t, 16> const iv = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff };
    std::array<uint8_t, 43> const data = {
        0x9b, 0x3c, 0xe4, 0x0a, 0xfe, 0x16, 0x75, 0xfe, 0xc9, 0x7e, 0x9f, 0x99, 0xaf, 0xb0, 0xb9, 0xbb,
        0x10, 0x1e, 0xb3, 0x04, 0x33, 0xe0, 0x84, 0x14, 0xcf, 0x83, 0x56, 0xb5, 0xa5, 0x3b, 0xfc, 0xe3,
        0x87, 0x9d, 0x6a, 0xd6, 0x4d, 0xe3, 0xa4, 0xf2, 0xcf, 0x3a, 0xea
    };

    std::string text;
    (quark_push_iterator{ int8 / zuc(key, iv) | int8, std::back_inserter(text) } << std::span<uint8_t const>{ data }).finish();
    // text == "The quick brown fox jumps over the lazy dog"
    // --8<-- [end:decrypt]
    EXPECT_EQ(text, "The quick brown fox jumps over the lazy dog"sv);
}

TEST(AlgorithmExamples, zuc_known)
{
    // --8<-- [start:known]
    std::array<uint8_t, 16> const key{};
    std::array<uint8_t, 16> const iv{};
    std::array<uint8_t, 8> const data{};

    std::string encrypted;
    (quark_push_iterator{ int8 | zuc(key, iv) / int8 | base16l, std::back_inserter(encrypted) } << std::span<uint8_t const>{ data }).finish();
    // encrypted == "27bede74018082da"
    // --8<-- [end:known]
    EXPECT_EQ(encrypted, "27bede74018082da"sv);
}

TEST(AlgorithmExamples, zuc_eea3)
{
    // --8<-- [start:eea3]
    std::array<uint8_t, 16> const key = { 0xe5, 0xbd, 0x3e, 0xa0, 0xeb, 0x55, 0xad, 0xe8, 0x66, 0xc6, 0xac, 0x58, 0xbd, 0x54, 0x30, 0x2a };

    std::string encrypted;
    (quark_push_iterator{ int8 | eea3(key, 0x56823, 24, 1) / int8 | base16l, std::back_inserter(encrypted) } << "The quick brown fox jumps over the lazy dog"sv).finish();
    // encrypted == "53ddc9a9...be4b68e2"
    // --8<-- [end:eea3]
    EXPECT_EQ(encrypted, "53ddc9a992b352388adcb8ef0d95bdcf11815134a5e496fd85cda0de63e59cdd7c5d70a84755a3be4b68e2"sv);
}

#endif
