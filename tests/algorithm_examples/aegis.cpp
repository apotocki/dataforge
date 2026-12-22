/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/aegis.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/aegis.html), the sections are named by their ids.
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
#include "dataforge/ciphers/aegis.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, aegis_encrypt)
{
    // --8<-- [start:encrypt]
    std::array<uint8_t, 16> const key = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    std::array<uint8_t, 16> const nonce = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff };

    std::string encrypted;
    (quark_push_iterator{ int8 | aegis128l(key, nonce) / int8 | base16l, std::back_inserter(encrypted) } << "The quick brown fox jumps over the lazy dog"sv).finish();
    // encrypted == "8b180d14...59c6b6d6"
    // --8<-- [end:encrypt]
    EXPECT_EQ(encrypted, "8b180d14625ff36b8da7a39cd77bf5b991068d32a58263361cae603908d536ea5fc805497c7363b463008c7f97dffa3a081802c6f3cdf502bad91ce7f5a605e39daa0420185e6f59c6b6d6"sv);
}

TEST(AlgorithmExamples, aegis_decrypt)
{
    // --8<-- [start:decrypt]
    std::array<uint8_t, 16> const key = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    std::array<uint8_t, 16> const nonce = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff };
    std::array<uint8_t, 75> const data = {
        0x8b, 0x18, 0x0d, 0x14, 0x62, 0x5f, 0xf3, 0x6b, 0x8d, 0xa7, 0xa3, 0x9c, 0xd7, 0x7b, 0xf5, 0xb9,
        0x91, 0x06, 0x8d, 0x32, 0xa5, 0x82, 0x63, 0x36, 0x1c, 0xae, 0x60, 0x39, 0x08, 0xd5, 0x36, 0xea,
        0x5f, 0xc8, 0x05, 0x49, 0x7c, 0x73, 0x63, 0xb4, 0x63, 0x00, 0x8c, 0x7f, 0x97, 0xdf, 0xfa, 0x3a,
        0x08, 0x18, 0x02, 0xc6, 0xf3, 0xcd, 0xf5, 0x02, 0xba, 0xd9, 0x1c, 0xe7, 0xf5, 0xa6, 0x05, 0xe3,
        0x9d, 0xaa, 0x04, 0x20, 0x18, 0x5e, 0x6f, 0x59, 0xc6, 0xb6, 0xd6
    };

    std::string text;
    (quark_push_iterator{ int8 / aegis128l(key, nonce) | int8, std::back_inserter(text) } << std::span<uint8_t const>{ data }).finish();
    // text == "The quick brown fox jumps over the lazy dog"
    // --8<-- [end:decrypt]
    EXPECT_EQ(text, "The quick brown fox jumps over the lazy dog"sv);
}

TEST(AlgorithmExamples, aegis_known)
{
    // --8<-- [start:known]
    std::array<uint8_t, 16> const key = { 0x10, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    std::array<uint8_t, 16> const nonce = { 0x10, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    std::array<uint8_t, 16> const data{};

    std::string encrypted;
    (quark_push_iterator{ int8 | aegis128l(key, nonce) / int8 | base16l, std::back_inserter(encrypted) } << std::span<uint8_t const>{ data }).finish();
    // encrypted == "c1c0e58b...a5c79ee4"
    // --8<-- [end:known]
    EXPECT_EQ(encrypted, "c1c0e58bd913006feba00f4b3cc3594e25835bfbb21632176cf03840687cb968cace4617af1bd0f7d064c639a5c79ee4"sv);
}

TEST(AlgorithmExamples, aegis_aead)
{
    // --8<-- [start:aead]
    std::array<uint8_t, 32> const key = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
    };
    std::array<uint8_t, 32> const nonce = {
        0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff,
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
    };

    std::string encrypted;
    (quark_push_iterator{ int8 | aegis256(key, nonce, "Invoice 42"sv) / int8 | base16l, std::back_inserter(encrypted) } << "The quick brown fox jumps over the lazy dog"sv).finish();
    // encrypted == "1853a163...ba3b21eb"
    // --8<-- [end:aead]
    EXPECT_EQ(encrypted, "1853a16313c28aef43ae26bcea71a7a4e48482940ec533472eef027e16275c596314d457a6bdd2a64e9b4d74fea2398ce0a054b895fd62d6744bb0ca5dee4e845669945f2074cbba3b21eb"sv);
}

#endif
