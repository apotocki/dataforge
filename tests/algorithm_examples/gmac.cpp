/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/gmac.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/gmac.html), the sections are named by their ids.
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
#include "dataforge/ciphers/gmac.hpp"
#include "dataforge/ciphers/aes.hpp"
#include "dataforge/ciphers/sm4.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, gmac_fox)
{
    // --8<-- [start:fox]
    std::array<uint8_t, 16> const key = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    std::array<uint8_t, 12> const iv = { 0xca, 0xfe, 0xba, 0xbe, 0xfa, 0xce, 0xdb, 0xad, 0xde, 0xca, 0xf8, 0x88 };

    std::string tag;
    (quark_push_iterator{ int8 | gmac(aes(128, key), iv) | base16l, std::back_inserter(tag) }
        << "The quick brown fox jumps over the lazy dog"sv).finish();
    // tag == "04de82c1...aeffb0b7"
    // --8<-- [end:fox]
    EXPECT_EQ(tag, "04de82c10d34bde2dd391131aeffb0b7"sv);
}

TEST(AlgorithmExamples, gmac_part)
{
    // --8<-- [start:part]
    std::array<uint8_t, 16> const key = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    std::array<uint8_t, 12> const iv = { 0xca, 0xfe, 0xba, 0xbe, 0xfa, 0xce, 0xdb, 0xad, 0xde, 0xca, 0xf8, 0x88 };
    std::string_view file = "Message: The quick brown fox jumps over the lazy dog."sv;

    std::string tag;
    quark_push_iterator it{ int8 | gmac(aes(128, key), iv) | base16l, std::back_inserter(tag) };
    it << file.substr(9, 43);  // the selection: offset 9, size 43
    it.finish();               // the tag is written here
    // tag == "04de82c1...aeffb0b7"
    // --8<-- [end:part]
    EXPECT_EQ(tag, "04de82c10d34bde2dd391131aeffb0b7"sv);
}

TEST(AlgorithmExamples, gmac_otheriv)
{
    // --8<-- [start:otheriv]
    std::array<uint8_t, 16> const key = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    std::array<uint8_t, 12> const iv = { 0xca, 0xfe, 0xba, 0xbe, 0xfa, 0xce, 0xdb, 0xad, 0xde, 0xca, 0xf8, 0x89 };

    std::string tag;
    (quark_push_iterator{ int8 | gmac(aes(128, key), iv) | base16l, std::back_inserter(tag) }
        << "The quick brown fox jumps over the lazy dog"sv).finish();
    // tag == "bd07e5b4...4ff34db6": another IV, another tag
    // --8<-- [end:otheriv]
    EXPECT_EQ(tag, "bd07e5b40d2cb01e6c6fb48a4ff34db6"sv);
}

TEST(AlgorithmExamples, gmac_aes256)
{
    // --8<-- [start:aes256]
    std::array<uint8_t, 32> const key = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
    };
    std::array<uint8_t, 12> const iv = { 0xca, 0xfe, 0xba, 0xbe, 0xfa, 0xce, 0xdb, 0xad, 0xde, 0xca, 0xf8, 0x88 };

    std::string tag;
    (quark_push_iterator{ int8 | gmac(aes(128, key), iv) | base16l, std::back_inserter(tag) }
        << "The quick brown fox jumps over the lazy dog"sv).finish();
    // tag == "9fa33bf9...8c96a7cc": the 32-byte key makes it AES-256
    // --8<-- [end:aes256]
    EXPECT_EQ(tag, "9fa33bf9a13f300919598a618c96a7cc"sv);
}

TEST(AlgorithmExamples, gmac_tag12)
{
    // --8<-- [start:tag12]
    std::array<uint8_t, 16> const key = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    std::array<uint8_t, 12> const iv = { 0xca, 0xfe, 0xba, 0xbe, 0xfa, 0xce, 0xdb, 0xad, 0xde, 0xca, 0xf8, 0x88 };

    std::string tag;
    (quark_push_iterator{ int8 | gmac(aes(128, key), iv, 12) | base16l, std::back_inserter(tag) }
        << "The quick brown fox jumps over the lazy dog"sv).finish();
    // tag == "04de82c1...dd391131": the first 12 bytes
    // --8<-- [end:tag12]
    EXPECT_EQ(tag, "04de82c10d34bde2dd391131"sv);
}

TEST(AlgorithmExamples, gmac_sm4)
{
    // --8<-- [start:sm4]
    std::array<uint8_t, 16> const key = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    std::array<uint8_t, 12> const iv = { 0xca, 0xfe, 0xba, 0xbe, 0xfa, 0xce, 0xdb, 0xad, 0xde, 0xca, 0xf8, 0x88 };

    std::string tag;
    (quark_push_iterator{ int8 | gmac(sm4(key), iv) | base16l, std::back_inserter(tag) }
        << "The quick brown fox jumps over the lazy dog"sv).finish();
    // tag == "47a2adcd...8e93fb1c"
    // --8<-- [end:sm4]
    EXPECT_EQ(tag, "47a2adcd84bbd8835de672ea8e93fb1c"sv);
}

TEST(AlgorithmExamples, gmac_empty)
{
    // --8<-- [start:empty]
    std::array<uint8_t, 16> const key{};
    std::array<uint8_t, 12> const iv{};

    std::string tag;
    quark_push_iterator{ int8 | gmac(aes(128, key), iv) | base16l, std::back_inserter(tag) }.finish();
    // tag == "58e2fcce...a4e7455a": GCM's test case 1
    // --8<-- [end:empty]
    EXPECT_EQ(tag, "58e2fccefa7e3061367f1d57a4e7455a"sv);
}

#endif
