/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/z85.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/z85.html), the sections are named by their ids.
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
#include "dataforge/base_xx/z85.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, z85_bytes)
{
    // --8<-- [start:bytes]
    const unsigned char data[] = { 0x86, 0x4F, 0xD2, 0x6F, 0xB5, 0x59, 0xF7, 0x5B };

    std::string text;
    (quark_push_iterator{ int8 | z85, std::back_inserter(text) } << std::span{ data }).finish();
    // text == "HelloWorld", the specification's test
    // --8<-- [end:bytes]
    EXPECT_EQ(text, "HelloWorld"sv);
}

TEST(AlgorithmExamples, z85_text)
{
    // --8<-- [start:text]
    std::string text;
    (quark_push_iterator{ int8 | z85, std::back_inserter(text) } << "Hello World!"sv).finish();
    // text == "nm=QNzY&b1A+]nf"
    // --8<-- [end:text]
    EXPECT_EQ(text, "nm=QNzY&b1A+]nf"sv);
}

TEST(AlgorithmExamples, z85_tail)
{
    // --8<-- [start:tail]
    std::string text;
    (quark_push_iterator{ int8 | z85, std::back_inserter(text) } << "foobar"sv).finish();
    // text == "w]zP%vr8"
    // --8<-- [end:tail]
    EXPECT_EQ(text, "w]zP%vr8"sv);
}

TEST(AlgorithmExamples, z85_key)
{
    // --8<-- [start:key]
    std::string_view line = R"(public-key = "rq:rM>}U?@Lns47E1%kR.o@n%FcmmsL/@{H8]yf7")"sv;

    std::string key;   // in hex
    (quark_push_iterator{ z85 | int8 | base16u, std::back_inserter(key) } << line.substr(14, 40)).finish();
    // key: 32 bytes, a Curve25519 public key
    // --8<-- [end:key]
    EXPECT_EQ(key, "54FCBA24E93249969316FB617C872BB0C1D1FF14800427C594CBFACF1BC2D652"sv);
}

#endif
