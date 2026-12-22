/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/magma.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/magma.html), the sections are named by their ids.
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
#include "dataforge/ciphers/magma.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, magma_encrypt)
{
    // --8<-- [start:encrypt]
    std::array<uint8_t, 32> const key = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
    };
    std::array<uint8_t, 8> const iv = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7 };

    std::string encrypted;
    (quark_push_iterator{ int8 | magma(key, cbc(iv, padding_type::pkcs)) / int8 | base16l, std::back_inserter(encrypted) } << "The quick brown fox jumps over the lazy dog"sv).finish();
    // encrypted == "541d4ff1...69f192a9"
    // --8<-- [end:encrypt]
    EXPECT_EQ(encrypted, "541d4ff16231709ea4d5cddf75367b2104ad34316859bc7814a1d9d79d8379c858e7f16e9374787260adfd6769f192a9"sv);
}

TEST(AlgorithmExamples, magma_decrypt)
{
    // --8<-- [start:decrypt]
    std::array<uint8_t, 32> const key = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
    };
    std::array<uint8_t, 8> const iv = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7 };
    std::array<uint8_t, 48> const data = {
        0x54, 0x1d, 0x4f, 0xf1, 0x62, 0x31, 0x70, 0x9e, 0xa4, 0xd5, 0xcd, 0xdf, 0x75, 0x36, 0x7b, 0x21,
        0x04, 0xad, 0x34, 0x31, 0x68, 0x59, 0xbc, 0x78, 0x14, 0xa1, 0xd9, 0xd7, 0x9d, 0x83, 0x79, 0xc8,
        0x58, 0xe7, 0xf1, 0x6e, 0x93, 0x74, 0x78, 0x72, 0x60, 0xad, 0xfd, 0x67, 0x69, 0xf1, 0x92, 0xa9
    };

    std::string text;
    (quark_push_iterator{ int8 / magma(key, cbc(iv, padding_type::pkcs)) | int8, std::back_inserter(text) } << std::span<uint8_t const>{ data }).finish();
    // text == "The quick brown fox jumps over the lazy dog"
    // --8<-- [end:decrypt]
    EXPECT_EQ(text, "The quick brown fox jumps over the lazy dog"sv);
}

TEST(AlgorithmExamples, magma_block)
{
    // --8<-- [start:block]
    std::array<uint8_t, 32> const key = {
        0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00,
        0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff
    };
    std::array<uint8_t, 8> const data = { 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10 };

    std::string encrypted;
    (quark_push_iterator{ int8 | magma(key, ecb()) / int8 | base16l, std::back_inserter(encrypted) } << std::span<uint8_t const>{ data }).finish();
    // encrypted == "4ee901e5c2d8ca3d"
    // --8<-- [end:block]
    EXPECT_EQ(encrypted, "4ee901e5c2d8ca3d"sv);
}

TEST(AlgorithmExamples, magma_gost89)
{
    // --8<-- [start:gost89]
    std::array<uint8_t, 32> const key = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
    };
    std::array<uint8_t, 8> const iv = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7 };
    using gost89 = magma_qrk<std::endian::little, throw_error_handler, gost89_mode>;
    gost89 const cipher{ std::span<uint8_t const>{ key }, gost89_cnt(iv, key_meshing::cryptopro), magma_sbox_CryptoPro_A };

    std::string encrypted;
    (quark_push_iterator{ int8 | cipher / int8 | base16l, std::back_inserter(encrypted) } << "The quick brown fox jumps over the lazy dog"sv).finish();
    // encrypted == "0c2e3760...4bb5e85c"
    // --8<-- [end:gost89]
    EXPECT_EQ(encrypted, "0c2e37600641ae1b85c0859ed22d56b18d0c050200e85b0e7c4d49940e7ca06cdadc0fd72315954bb5e85c"sv);
}

#endif
