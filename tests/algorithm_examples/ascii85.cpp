/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/ascii85.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/ascii85.html), the sections are named by their ids.
#include <gtest/gtest.h>

#include "../test_common.hpp"

#if DATAFORGE_TEST_FULL_SUITE

// --8<-- [start:includes]
#include <iterator>
#include <span>
#include <string>
#include <string_view>

#include "dataforge/quark_push_iterator.hpp"
#include "dataforge/base_xx/ascii85.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, ascii85_text)
{
    // --8<-- [start:text]
    std::string text;
    (quark_push_iterator{ int8 | ascii85, std::back_inserter(text) } << "Hello World!"sv).finish();
    // text == R"(87cURD]i,"Ebo80)"
    // --8<-- [end:text]
    EXPECT_EQ(text, "87cURD]i,\"Ebo80"sv);
}

TEST(AlgorithmExamples, ascii85_tail)
{
    // --8<-- [start:tail]
    std::string text;
    (quark_push_iterator{ int8 | ascii85, std::back_inserter(text) } << "foobar"sv).finish();
    // text == R"(AoDTs@<))"
    // --8<-- [end:tail]
    EXPECT_EQ(text, "AoDTs@<)"sv);
}

TEST(AlgorithmExamples, ascii85_zeros)
{
    // --8<-- [start:zeros]
    const unsigned char data[] = { 0x00, 0x00, 0x00, 0x00, 0x66, 0x6F, 0x6F, 0x62 };

    std::string text;
    (quark_push_iterator{ int8 | ascii85, std::back_inserter(text) } << std::span{ data }).finish();
    // text == R"(zAoDTs)": z for the four zero bytes
    // --8<-- [end:zeros]
    EXPECT_EQ(text, "zAoDTs"sv);
}

TEST(AlgorithmExamples, ascii85_spaces)
{
    // --8<-- [start:spaces]
    std::string text;
    (quark_push_iterator{ int8 | ascii85_with_y, std::back_inserter(text) } << "name    value   "sv).finish();
    // text == R"(DIIBnyG%#30AKW*<)": y for four spaces
    // --8<-- [end:spaces]
    EXPECT_EQ(text, "DIIBnyG%#30AKW*<"sv);
}

TEST(AlgorithmExamples, ascii85_decode)
{
    // --8<-- [start:decode]
    std::string text;
    (quark_push_iterator{ ascii85 | int8, std::back_inserter(text) } << R"(87cUR D]i,"  Ebo80)"sv).finish();
    // text == "Hello World!"
    // --8<-- [end:decode]
    EXPECT_EQ(text, "Hello World!"sv);
}

TEST(AlgorithmExamples, ascii85_pdf)
{
    // --8<-- [start:pdf]
    std::string_view pdf = R"(stream 6<#'U87cURD^cf.C*5rE~> endstream)"sv;

    std::string text;
    (quark_push_iterator{ ascii85 | int8, std::back_inserter(text) } << pdf.substr(7, pdf.find("~>") - 7)).finish();
    // text == "BT (Hello) Tj ET"
    // --8<-- [end:pdf]
    EXPECT_EQ(text, "BT (Hello) Tj ET"sv);
}

#endif
