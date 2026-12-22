/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/kuznyechik.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/kuznyechik.html), the sections are named by their ids.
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
#include "dataforge/ciphers/kuznyechik.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, kuznyechik_encrypt)
{
    // --8<-- [start:encrypt]
    std::array<uint8_t, 32> const key = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
    };
    std::array<uint8_t, 16> const iv = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff };

    std::string encrypted;
    (quark_push_iterator{ int8 | kuznyechik(key, cbc(iv, padding_type::pkcs)) / int8 | base16l, std::back_inserter(encrypted) } << "The quick brown fox jumps over the lazy dog"sv).finish();
    // encrypted == "ee58b4eb...694567c1"
    // --8<-- [end:encrypt]
    EXPECT_EQ(encrypted, "ee58b4ebc28c88c722daf834990b246382916856d3180ae50dd613fdf4a1b4e602ba7fbe608aeec1eedc3161694567c1"sv);
}

TEST(AlgorithmExamples, kuznyechik_decrypt)
{
    // --8<-- [start:decrypt]
    std::array<uint8_t, 32> const key = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
    };
    std::array<uint8_t, 16> const iv = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff };
    std::array<uint8_t, 48> const data = {
        0xee, 0x58, 0xb4, 0xeb, 0xc2, 0x8c, 0x88, 0xc7, 0x22, 0xda, 0xf8, 0x34, 0x99, 0x0b, 0x24, 0x63,
        0x82, 0x91, 0x68, 0x56, 0xd3, 0x18, 0x0a, 0xe5, 0x0d, 0xd6, 0x13, 0xfd, 0xf4, 0xa1, 0xb4, 0xe6,
        0x02, 0xba, 0x7f, 0xbe, 0x60, 0x8a, 0xee, 0xc1, 0xee, 0xdc, 0x31, 0x61, 0x69, 0x45, 0x67, 0xc1
    };

    std::string text;
    (quark_push_iterator{ int8 / kuznyechik(key, cbc(iv, padding_type::pkcs)) | int8, std::back_inserter(text) } << std::span<uint8_t const>{ data }).finish();
    // text == "The quick brown fox jumps over the lazy dog"
    // --8<-- [end:decrypt]
    EXPECT_EQ(text, "The quick brown fox jumps over the lazy dog"sv);
}

TEST(AlgorithmExamples, kuznyechik_block)
{
    // --8<-- [start:block]
    std::array<uint8_t, 32> const key = {
        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef
    };
    std::array<uint8_t, 16> const data = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x00, 0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88 };

    std::string encrypted;
    (quark_push_iterator{ int8 | kuznyechik(key, ecb()) / int8 | base16l, std::back_inserter(encrypted) } << std::span<uint8_t const>{ data }).finish();
    // encrypted == "7f679d90bebc24305a468d42b9d4edcd"
    // --8<-- [end:block]
    EXPECT_EQ(encrypted, "7f679d90bebc24305a468d42b9d4edcd"sv);
}

TEST(AlgorithmExamples, kuznyechik_mgm)
{
    // --8<-- [start:mgm]
    std::array<uint8_t, 32> const key = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
    };
    std::array<uint8_t, 16> const nonce = { 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f };

    std::string encrypted;
    (quark_push_iterator{ int8 | kuznyechik(key, mgm(nonce, "Invoice 42"sv)) / int8 | base16l, std::back_inserter(encrypted) } << "The quick brown fox jumps over the lazy dog"sv).finish();
    // encrypted == "a4396f85...c252abd0"
    // --8<-- [end:mgm]
    EXPECT_EQ(encrypted, "a4396f85699b08396dad5072737749aeedc3c3e9643b326c4c9c91b7d7a37bf659c1cc894a227482d94c1590bdc11401e64a717086919bc252abd0"sv);
}

#endif
