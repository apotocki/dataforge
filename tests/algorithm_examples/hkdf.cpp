/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/hkdf.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/hkdf.html), the sections are named by their ids.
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
#include "dataforge/hashes/kdf.hpp"
#include "dataforge/hashes/sha2.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, hkdf_rfc5869)
{
    // --8<-- [start:rfc5869]
    std::array<uint8_t, 22> ikm;
    ikm.fill(0x0b);
    std::array<uint8_t, 13> const salt = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };
    std::array<uint8_t, 10> const info = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9 };

    std::string okm;
    (quark_push_iterator{ int8 | hkdf(sha256, salt, info, 42) | base16l, std::back_inserter(okm) } << std::span{ ikm }).finish();
    // okm == "3cb25f25...87185865": RFC 5869, test case 1
    // --8<-- [end:rfc5869]
    EXPECT_EQ(okm, "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"sv);
}

TEST(AlgorithmExamples, hkdf_part)
{
    // --8<-- [start:part]
    std::string const file = "secret: "s + std::string(22, '\x0b') + std::string(2, '\0');
    std::array<uint8_t, 13> const salt = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };
    std::array<uint8_t, 10> const info = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9 };

    std::string okm;
    quark_push_iterator it{ int8 | hkdf(sha256, salt, info, 42) | base16l, std::back_inserter(okm) };
    it << std::string_view{ file }.substr(8, 22);  // the selection: offset 8, size 22
    it.finish();                                   // the key is derived here
    // okm == "3cb25f25...87185865"
    // --8<-- [end:part]
    EXPECT_EQ(okm, "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"sv);
}

TEST(AlgorithmExamples, hkdf_label)
{
    // --8<-- [start:label]
    std::array<uint8_t, 22> ikm;
    ikm.fill(0x0b);
    std::array<uint8_t, 13> const salt = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };

    std::string okm;
    (quark_push_iterator{ int8 | hkdf(sha256, salt, "encryption key"sv, 32) | base16l, std::back_inserter(okm) }
        << std::span{ ikm }).finish();
    // okm == "668fe543...bd73f556"
    // --8<-- [end:label]
    EXPECT_EQ(okm, "668fe543851e4e765d01b5ebcfa42360797dd2681b34087fb08ad43bbd73f556"sv);
}

TEST(AlgorithmExamples, hkdf_extract)
{
    // --8<-- [start:extract]
    std::array<uint8_t, 22> ikm;
    ikm.fill(0x0b);
    std::array<uint8_t, 13> const salt = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };

    std::string prk;
    (quark_push_iterator{ int8 | hkdf_extract(sha256, salt) | base16l, std::back_inserter(prk) } << std::span{ ikm }).finish();
    // prk == "07770936...d7c2b3e5"
    // --8<-- [end:extract]
    EXPECT_EQ(prk, "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"sv);
}

TEST(AlgorithmExamples, hkdf_expand)
{
    // --8<-- [start:expand]
    std::array<uint8_t, 32> const prk = {
        0x07, 0x77, 0x09, 0x36, 0x2c, 0x2e, 0x32, 0xdf, 0x0d, 0xdc, 0x3f, 0x0d, 0xc4, 0x7b, 0xba, 0x63,
        0x90, 0xb6, 0xc7, 0x3b, 0xb5, 0x0f, 0x9c, 0x31, 0x22, 0xec, 0x84, 0x4a, 0xd7, 0xc2, 0xb3, 0xe5
    };
    std::array<uint8_t, 10> const info = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9 };

    std::string okm;
    (quark_push_iterator{ int8 | hkdf_expand(sha256, info, 42) | base16l, std::back_inserter(okm) } << std::span{ prk }).finish();
    // okm == "3cb25f25...87185865"
    // --8<-- [end:expand]
    EXPECT_EQ(okm, "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"sv);
}

TEST(AlgorithmExamples, hkdf_nosalt)
{
    // --8<-- [start:nosalt]
    std::array<uint8_t, 22> ikm;
    ikm.fill(0x0b);

    std::string okm;
    (quark_push_iterator{ int8 | hkdf(sha256, ""sv, ""sv, 42) | base16l, std::back_inserter(okm) } << std::span{ ikm }).finish();
    // okm == "8da4e775...b61a96c8": RFC 5869, test case 3
    // --8<-- [end:nosalt]
    EXPECT_EQ(okm, "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"sv);
}

TEST(AlgorithmExamples, hkdf_empty)
{
    // --8<-- [start:empty]
    std::array<uint8_t, 13> const salt = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };
    std::array<uint8_t, 10> const info = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9 };

    std::string okm;
    quark_push_iterator{ int8 | hkdf(sha256, salt, info, 42) | base16l, std::back_inserter(okm) }.finish();
    // okm == "4dd449ba...97a52d03"
    // --8<-- [end:empty]
    EXPECT_EQ(okm, "4dd449ba1911c57d79603e7e902452f79601b5e4d7b235ce0e11a7789a17766099725013cd1c97a52d03"sv);
}

#endif
