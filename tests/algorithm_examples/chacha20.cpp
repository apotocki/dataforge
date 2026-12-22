/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/chacha20.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/chacha20.html), the sections are named by their ids.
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
#include "dataforge/ciphers/chacha.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, chacha20_encrypt)
{
    // --8<-- [start:encrypt]
    std::array<uint8_t, 32> const key = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
    };
    std::array<uint8_t, 12> const nonce = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb };

    std::string encrypted;
    (quark_push_iterator{ int8 | chacha20(key, nonce) / int8 | base16l, std::back_inserter(encrypted) } << "The quick brown fox jumps over the lazy dog"sv).finish();
    // encrypted == "447d0d7c...41cef204"
    // --8<-- [end:encrypt]
    EXPECT_EQ(encrypted, "447d0d7c12c25b3bcd471ff0892979b1f8e47efa0f440db44c5102d84cb6178c03e491d4c584c141cef204"sv);
}

TEST(AlgorithmExamples, chacha20_decrypt)
{
    // --8<-- [start:decrypt]
    std::array<uint8_t, 32> const key = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
    };
    std::array<uint8_t, 12> const nonce = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb };
    std::array<uint8_t, 43> const data = {
        0x44, 0x7d, 0x0d, 0x7c, 0x12, 0xc2, 0x5b, 0x3b, 0xcd, 0x47, 0x1f, 0xf0, 0x89, 0x29, 0x79, 0xb1,
        0xf8, 0xe4, 0x7e, 0xfa, 0x0f, 0x44, 0x0d, 0xb4, 0x4c, 0x51, 0x02, 0xd8, 0x4c, 0xb6, 0x17, 0x8c,
        0x03, 0xe4, 0x91, 0xd4, 0xc5, 0x84, 0xc1, 0x41, 0xce, 0xf2, 0x04
    };

    std::string text;
    (quark_push_iterator{ int8 / chacha20(key, nonce) | int8, std::back_inserter(text) } << std::span<uint8_t const>{ data }).finish();
    // text == "The quick brown fox jumps over the lazy dog"
    // --8<-- [end:decrypt]
    EXPECT_EQ(text, "The quick brown fox jumps over the lazy dog"sv);
}

TEST(AlgorithmExamples, chacha20_known)
{
    // --8<-- [start:known]
    std::array<uint8_t, 32> const key = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
    };
    std::array<uint8_t, 12> const nonce = { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00 };

    std::string encrypted;
    (quark_push_iterator{ int8 | chacha20(key, nonce, 1) / int8 | base16l, std::back_inserter(encrypted) } <<
        "Ladies and Gentlemen of the class of '99: If I could offer you "
        "only one tip for the future, sunscreen would be it."sv).finish();
    // encrypted == "6e2e359a...5e42874d"
    // --8<-- [end:known]
    EXPECT_EQ(encrypted, "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0bf91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d807ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab77937365af90bbf74a35be6b40b8eedf2785e42874d"sv);
}

TEST(AlgorithmExamples, chacha20_aead)
{
    // --8<-- [start:aead]
    std::array<uint8_t, 32> const key = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
    };
    std::array<uint8_t, 12> const nonce = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb };

    std::string encrypted;
    (quark_push_iterator{ int8 | chacha20_poly1305(key, nonce, "Invoice 42"sv) / int8 | base16l, std::back_inserter(encrypted) } << "The quick brown fox jumps over the lazy dog"sv).finish();
    // encrypted == "94245be6...f7bdc11e"
    // --8<-- [end:aead]
    EXPECT_EQ(encrypted, "94245be6f6ddb7b434def98fe85a56f153e4dcb268f68e3a4ea51f72f8ee3cc5bf7791f2e1e62aa73f841c8be9989fdca8770099479bcaf7bdc11e"sv);
}

TEST(AlgorithmExamples, chacha20_xaead)
{
    // --8<-- [start:xaead]
    std::array<uint8_t, 32> const key = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
    };
    std::array<uint8_t, 24> const nonce = {
        0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff,
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07
    };

    std::string encrypted;
    (quark_push_iterator{ int8 | xchacha20_poly1305(key, nonce, "Invoice 42"sv) / int8 | base16l, std::back_inserter(encrypted) } << "The quick brown fox jumps over the lazy dog"sv).finish();
    // encrypted == "4395b342...3a348784"
    // --8<-- [end:xaead]
    EXPECT_EQ(encrypted, "4395b34256e1881e6ccaa0737a0ad2050da98dae5d7db269a98aebf6513efe731eaf267aa83501d97145662eb2dedc45e4f188443217653a348784"sv);
}

#endif
