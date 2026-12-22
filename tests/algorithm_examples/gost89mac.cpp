/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/gost89mac.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/gost89mac.html), the sections are named by their ids.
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
#include "dataforge/ciphers/gost89_mac.hpp"
#include "dataforge/ciphers/magma.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, gost89mac_engine)
{
    // --8<-- [start:engine]
    std::array<uint8_t, 32> const key = {
        0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f
    };
    std::array<uint8_t, 23> const data = {
        0x03, 0x0a, 0x11, 0x18, 0x1f, 0x26, 0x2d, 0x34, 0x3b, 0x42, 0x49, 0x50, 0x57, 0x5e, 0x65, 0x6c,
        0x73, 0x7a, 0x81, 0x88, 0x8f, 0x96, 0x9d
    };

    auto const mac = gost89_mac(magma_qrk<std::endian::little>{ std::span{ key }, ecb(), magma_sbox_CryptoPro_A }, 4,
        key_meshing::cryptopro);
    std::string tag;
    (quark_push_iterator{ int8 | mac | base16l, std::back_inserter(tag) } << std::span{ data }).finish();
    // tag == "9b3fd03b": gost-engine's gost-mac
    // --8<-- [end:engine]
    EXPECT_EQ(tag, "9b3fd03b"sv);
}

TEST(AlgorithmExamples, gost89mac_part)
{
    // --8<-- [start:part]
    std::array<uint8_t, 32> const key = {
        0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f
    };
    std::array<uint8_t, 25> const file = {
        0xff, 0x03, 0x0a, 0x11, 0x18, 0x1f, 0x26, 0x2d, 0x34, 0x3b, 0x42, 0x49, 0x50, 0x57, 0x5e, 0x65,
        0x6c, 0x73, 0x7a, 0x81, 0x88, 0x8f, 0x96, 0x9d, 0xff
    };

    auto const mac = gost89_mac(magma_qrk<std::endian::little>{ std::span{ key }, ecb(), magma_sbox_CryptoPro_A }, 4,
        key_meshing::cryptopro);
    std::string tag;
    quark_push_iterator it{ int8 | mac | base16l, std::back_inserter(tag) };
    it << std::span{ file }.subspan(1, 23); // the selection: offset 1, size 23
    it.finish();                             // the tag is written here
    // tag == "9b3fd03b"
    // --8<-- [end:part]
    EXPECT_EQ(tag, "9b3fd03b"sv);
}

TEST(AlgorithmExamples, gost89mac_tag8)
{
    // --8<-- [start:tag8]
    std::array<uint8_t, 32> const key = {
        0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f
    };
    std::array<uint8_t, 23> const data = {
        0x03, 0x0a, 0x11, 0x18, 0x1f, 0x26, 0x2d, 0x34, 0x3b, 0x42, 0x49, 0x50, 0x57, 0x5e, 0x65, 0x6c,
        0x73, 0x7a, 0x81, 0x88, 0x8f, 0x96, 0x9d
    };

    auto const mac = gost89_mac(magma_qrk<std::endian::little>{ std::span{ key }, ecb(), magma_sbox_CryptoPro_A }, 8,
        key_meshing::cryptopro);
    std::string tag;
    (quark_push_iterator{ int8 | mac | base16l, std::back_inserter(tag) } << std::span{ data }).finish();
    // tag == "9b3fd03bc25032f8": the whole state
    // --8<-- [end:tag8]
    EXPECT_EQ(tag, "9b3fd03bc25032f8"sv);
}

TEST(AlgorithmExamples, gost89mac_tc26z)
{
    // --8<-- [start:tc26z]
    std::array<uint8_t, 32> const key = {
        0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f
    };
    std::array<uint8_t, 8> const data = { 0x03, 0x0a, 0x11, 0x18, 0x1f, 0x26, 0x2d, 0x34 };

    auto const mac = gost89_mac(magma_qrk<std::endian::little>{ std::span{ key }, ecb(), magma_default_sbox }, 4,
        key_meshing::cryptopro);
    std::string tag;
    (quark_push_iterator{ int8 | mac | base16l, std::back_inserter(tag) } << std::span{ data }).finish();
    // tag == "ae38e30e": gost-engine's gost-mac-12
    // --8<-- [end:tc26z]
    EXPECT_EQ(tag, "ae38e30e"sv);
}

TEST(AlgorithmExamples, gost89mac_iv)
{
    // --8<-- [start:iv]
    std::array<uint8_t, 32> const key = {
        0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f
    };
    std::array<uint8_t, 23> const data = {
        0x03, 0x0a, 0x11, 0x18, 0x1f, 0x26, 0x2d, 0x34, 0x3b, 0x42, 0x49, 0x50, 0x57, 0x5e, 0x65, 0x6c,
        0x73, 0x7a, 0x81, 0x88, 0x8f, 0x96, 0x9d
    };
    std::array<uint8_t, 8> const iv = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07 };

    auto const mac = gost89_mac(magma_qrk<std::endian::little>{ std::span{ key }, ecb(), magma_sbox_CryptoPro_A }, 4,
        key_meshing::cryptopro, std::span{ iv });
    std::string tag;
    (quark_push_iterator{ int8 | mac | base16l, std::back_inserter(tag) } << std::span{ data }).finish();
    // tag == "f2235af3"
    // --8<-- [end:iv]
    EXPECT_EQ(tag, "f2235af3"sv);
}

TEST(AlgorithmExamples, gost89mac_empty)
{
    // --8<-- [start:empty]
    std::array<uint8_t, 32> const key = {
        0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f
    };

    auto const mac = gost89_mac(magma_qrk<std::endian::little>{ std::span{ key }, ecb(), magma_sbox_CryptoPro_A }, 4,
        key_meshing::cryptopro);
    std::string tag;
    quark_push_iterator{ int8 | mac | base16l, std::back_inserter(tag) }.finish();
    // tag == "00000000": no blocks, the tag is the IV (zeros)
    // --8<-- [end:empty]
    EXPECT_EQ(tag, "00000000"sv);
}

#endif
