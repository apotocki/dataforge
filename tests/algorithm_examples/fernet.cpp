/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/fernet.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/fernet.html), the sections are named by their ids.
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
#include "dataforge/ciphers/fernet.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, fernet_encrypt)
{
    // --8<-- [start:encrypt]
    auto const key = fernet_key_decode("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="sv);
    std::array<uint8_t, 16> const iv = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff };
    std::string const token = fernet_encrypt(key, "The quick brown fox jumps over the lazy dog"sv, iv, 1767225600);
    // --8<-- [end:encrypt]
    EXPECT_EQ(token, "gAAAAABpVbkA8PHy8_T19vf4-fr7_P3-_0XNHCnp60y0bxIWIFjG09s7-zlrLqREj03TUza6SKSejmAAJUrX9tpHW3Wl6vuU-Ye5_qlCes_520dKjbtkl2u6BmOAvLEXjSK2OyFBYGfW"sv);
}

TEST(AlgorithmExamples, fernet_decrypt)
{
    // --8<-- [start:decrypt]
    auto const key = fernet_key_decode("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="sv);
    std::string_view const token =
        "gAAAAABpVbkA8PHy8_T19vf4-fr7_P3-_0XNHCnp60y0bxIWIFjG09s7-zlrLqREj03TUza6SKSejmAAJUrX9tpH"
        "W3Wl6vuU-Ye5_qlCes_520dKjbtkl2u6BmOAvLEXjSK2OyFBYGfW"sv;
    auto const message = fernet_decrypt(key, token);
    std::string const text{ message.plaintext.begin(), message.plaintext.end() };
    // text == "The quick brown fox jumps over the lazy dog", message.timestamp == 1767225600
    // --8<-- [end:decrypt]
    EXPECT_EQ(text, "The quick brown fox jumps over the lazy dog"sv);
}

TEST(AlgorithmExamples, fernet_known)
{
    // --8<-- [start:known]
    auto const key = fernet_key_decode("cw_0x689RpI-jtRR7oE8h_eQsKImvJapLeSbXpwF4e4="sv);
    std::string_view const token =
        "gAAAAAAdwJ6wAAECAwQFBgcICQoLDA0ODy021cpGVWKZ_eEwCGM4BLLF_5CV9dOPmrhuVUPgJobwOz7JcbmrR64j"
        "VmpU4IwqDA=="sv;
    auto const message = fernet_decrypt(key, token);
    std::string const text{ message.plaintext.begin(), message.plaintext.end() };
    // text == "hello"
    // --8<-- [end:known]
    EXPECT_EQ(text, "hello"sv);
}

#endif
