/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/base58.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/base58.html), the sections are named by their ids.
#include <gtest/gtest.h>

#include "../test_common.hpp"

#if DATAFORGE_TEST_FULL_SUITE

// --8<-- [start:includes]
#include <iterator>
#include <span>
#include <string>
#include <string_view>

#include "dataforge/quark_push_iterator.hpp"
#include "dataforge/base_xx/base16.hpp"
#include "dataforge/base_xx/base58.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, base58_text)
{
    // --8<-- [start:text]
    std::string text;
    (quark_push_iterator{ int8 | base58(base58_type::BITCOIN), std::back_inserter(text) } << "Hello World!"sv).finish();
    // text == "2NEpo7TZRRrLZSi2U": the Internet-Draft's vector
    // --8<-- [end:text]
    EXPECT_EQ(text, "2NEpo7TZRRrLZSi2U"sv);
}

TEST(AlgorithmExamples, base58_zeros)
{
    // --8<-- [start:zeros]
    const unsigned char data[] = {
        0x00, 0x00, 0x28, 0x7F, 0xB4, 0xCD
    };

    std::string text;
    (quark_push_iterator{ int8 | base58(base58_type::BITCOIN), std::back_inserter(text) } << std::span{ data }).finish();
    // text == "11233QC4": a 1 for each zero byte
    // --8<-- [end:zeros]
    EXPECT_EQ(text, "11233QC4"sv);
}

TEST(AlgorithmExamples, base58_flickr)
{
    // --8<-- [start:flickr]
    std::string text;
    (quark_push_iterator{ int8 | base58(base58_type::FLICKR), std::back_inserter(text) } << "Hello World!"sv).finish();
    // text == "2nePN7syqqRkyrH2t": the same number, other letters
    // --8<-- [end:flickr]
    EXPECT_EQ(text, "2nePN7syqqRkyrH2t"sv);
}

TEST(AlgorithmExamples, base58_address)
{
    // --8<-- [start:address]
    std::string_view uri = "bitcoin:16ftSEQ4ctQFDtVZiUBusQUjRrGhM3JYwe?amount=0.1"sv;

    std::string bytes;   // in hex
    (quark_push_iterator{ base58check(base58_type::BITCOIN) | int8 | base16u, std::back_inserter(bytes) } << uri.substr(8, 34)).finish();
    // bytes == "003E335F0AB209A2249FB64BADF3C1E4B0A8C8EA70": version, hash
    // --8<-- [end:address]
    EXPECT_EQ(bytes, "003E335F0AB209A2249FB64BADF3C1E4B0A8C8EA70"sv);
}

TEST(AlgorithmExamples, base58_check)
{
    // --8<-- [start:check]
    const unsigned char data[] = {
        0x00, 0x3E, 0x33, 0x5F, 0x0A, 0xB2, 0x09, 0xA2, 0x24, 0x9F, 0xB6, 0x4B,
        0xAD, 0xF3, 0xC1, 0xE4, 0xB0, 0xA8, 0xC8, 0xEA, 0x70
    };

    std::string text;
    (quark_push_iterator{ int8 | base58check(base58_type::BITCOIN), std::back_inserter(text) } << std::span{ data }).finish();
    // text == "16ftSEQ4ctQFDtVZiUBusQUjRrGhM3JYwe": the address
    // --8<-- [end:check]
    EXPECT_EQ(text, "16ftSEQ4ctQFDtVZiUBusQUjRrGhM3JYwe"sv);
}

TEST(AlgorithmExamples, base58_ripple)
{
    // --8<-- [start:ripple]
    std::string bytes;   // in hex
    (quark_push_iterator{ base58check(base58_type::RIPPLE) | int8 | base16u, std::back_inserter(bytes) } << "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"sv).finish();
    // bytes == "00B5F762798A53D543A014CAF8B297CFF8F2F937E8": version, account
    // --8<-- [end:ripple]
    EXPECT_EQ(bytes, "00B5F762798A53D543A014CAF8B297CFF8F2F937E8"sv);
}

TEST(AlgorithmExamples, base58_ipfs)
{
    // --8<-- [start:ipfs]
    std::string bytes;   // in hex
    (quark_push_iterator{ base58(base58_type::BITCOIN) | int8 | base16u, std::back_inserter(bytes) } << "QmUNLLsPACCz1vLxQVkXqqLX5R1X345qqfHbsf67hvA3Nn"sv).finish();
    // bytes == "122059948439065F29619EF41280CBB932BE52C56D99C5966B65E0111239F098BBEF": SHA-256, 32 bytes, the hash
    // --8<-- [end:ipfs]
    EXPECT_EQ(bytes, "122059948439065F29619EF41280CBB932BE52C56D99C5966B65E0111239F098BBEF"sv);
}

#endif
