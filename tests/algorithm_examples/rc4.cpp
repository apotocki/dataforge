/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/rc4.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/rc4.html), the sections are named by their ids.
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
#include "dataforge/ciphers/rc4.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, rc4_encrypt)
{
    // --8<-- [start:encrypt]
    std::array<uint8_t, 16> const key = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };

    std::string encrypted;
    (quark_push_iterator{ int8 | rc4(key) / int8 | base16l, std::back_inserter(encrypted) } << "The quick brown fox jumps over the lazy dog"sv).finish();
    // encrypted == "bdf425d9...38e5385a"
    // --8<-- [end:encrypt]
    EXPECT_EQ(encrypted, "bdf425d9369770af6dfbf5b461aa446fb51ef97f98c22f9efcbecaaf9c45c376335f6b7351799b38e5385a"sv);
}

TEST(AlgorithmExamples, rc4_decrypt)
{
    // --8<-- [start:decrypt]
    std::array<uint8_t, 16> const key = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    std::array<uint8_t, 43> const data = {
        0xbd, 0xf4, 0x25, 0xd9, 0x36, 0x97, 0x70, 0xaf, 0x6d, 0xfb, 0xf5, 0xb4, 0x61, 0xaa, 0x44, 0x6f,
        0xb5, 0x1e, 0xf9, 0x7f, 0x98, 0xc2, 0x2f, 0x9e, 0xfc, 0xbe, 0xca, 0xaf, 0x9c, 0x45, 0xc3, 0x76,
        0x33, 0x5f, 0x6b, 0x73, 0x51, 0x79, 0x9b, 0x38, 0xe5, 0x38, 0x5a
    };

    std::string text;
    (quark_push_iterator{ int8 / rc4(key) | int8, std::back_inserter(text) } << std::span<uint8_t const>{ data }).finish();
    // text == "The quick brown fox jumps over the lazy dog"
    // --8<-- [end:decrypt]
    EXPECT_EQ(text, "The quick brown fox jumps over the lazy dog"sv);
}

TEST(AlgorithmExamples, rc4_known)
{
    // --8<-- [start:known]

    std::string encrypted;
    (quark_push_iterator{ int8 | rc4("Key"sv) / int8 | base16l, std::back_inserter(encrypted) } << "Plaintext"sv).finish();
    // encrypted == "bbf316e8d940af0ad3"
    // --8<-- [end:known]
    EXPECT_EQ(encrypted, "bbf316e8d940af0ad3"sv);
}

TEST(AlgorithmExamples, rc4_drop)
{
    // --8<-- [start:drop]
    std::array<uint8_t, 16> const key = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };

    std::string encrypted;
    (quark_push_iterator{ int8 | rc4(key, 768) / int8 | base16l, std::back_inserter(encrypted) } << "The quick brown fox jumps over the lazy dog"sv).finish();
    // encrypted == "2e77409c...870c3d11"
    // --8<-- [end:drop]
    EXPECT_EQ(encrypted, "2e77409c0b28a17780802544053453456ea2b0cfcfd2a863e818ed0c556d0ddb54477c24fc808e870c3d11"sv);
}

#endif
