/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/textencoding.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/textencoding.html), the sections are named by their ids.
#include <gtest/gtest.h>

#include "../test_common.hpp"

#if DATAFORGE_TEST_FULL_SUITE

// --8<-- [start:includes]
#include <iterator>
#include <string>
#include <string_view>

#include "dataforge/quark_push_iterator.hpp"
#include "dataforge/base_xx/base16.hpp"
#include "dataforge/unicode/icu.hpp"
#include "dataforge/unicode/utf.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, textencoding_utf16)
{
    // --8<-- [start:utf16]
    std::string_view text = "\xD0\x9F\xD1\x80\xD0\xB8\xD0\xB2\xD0\xB5\xD1\x82"sv;   // a Russian word in UTF-8

    std::string bytes;
    (quark_push_iterator{ icu_qrk<>("UTF-8") | utf16 | icu_qrk<>("UTF-16LE"), std::back_inserter(bytes) } << text).finish();

    std::string hex;
    (quark_push_iterator{ int8 | base16u, std::back_inserter(hex) } << bytes).finish();
    // hex == "1F0440043804320435044204"
    // --8<-- [end:utf16]
    EXPECT_EQ(hex, "1F0440043804320435044204"sv);
}

TEST(AlgorithmExamples, textencoding_legacy)
{
    // --8<-- [start:legacy]
    std::string_view text = "\xD0\x9F\xD1\x80\xD0\xB8\xD0\xB2\xD0\xB5\xD1\x82"sv;   // a Russian word in UTF-8

    std::string bytes;
    (quark_push_iterator{ icu_qrk<>("UTF-8") | utf16 | icu_qrk<>("windows-1251"), std::back_inserter(bytes) } << text).finish();

    std::string hex;
    (quark_push_iterator{ int8 | base16u, std::back_inserter(hex) } << bytes).finish();
    // hex == "CFF0E8E2E5F2"
    // --8<-- [end:legacy]
    EXPECT_EQ(hex, "CFF0E8E2E5F2"sv);
}

TEST(AlgorithmExamples, textencoding_missing)
{
    // --8<-- [start:missing]
    using escaping = icu_qrk<icu_basic_escaper_handler<>>;

    std::string bytes;
    (quark_push_iterator{ escaping("UTF-8") | utf16 | escaping("ISO-8859-1"), std::back_inserter(bytes) }
        << "Caf\xC3\xA9, 5 \xE2\x82\xAC"sv).finish();   // the euro sign isn't in ISO-8859-1

    std::string hex;
    (quark_push_iterator{ int8 | base16u, std::back_inserter(hex) } << bytes).finish();
    // bytes == "Caf\xE9, 5 \\u20ac"
    // --8<-- [end:missing]
    EXPECT_EQ(hex, "436166E92C2035205C7532306163"sv);
}

TEST(AlgorithmExamples, textencoding_wrong)
{
    // --8<-- [start:wrong]
    using escaping = icu_qrk<icu_basic_escaper_handler<>>;

    std::string text;   // the input is windows-1252, not UTF-8
    (quark_push_iterator{ escaping("UTF-8") | utf16 | escaping("UTF-8"), std::back_inserter(text) } << "Caf\xE9."sv).finish();
    // text == "Caf\\xe9.", a byte that is no character
    // --8<-- [end:wrong]
    EXPECT_EQ(text, "Caf\\xe9."sv);
}

#endif
