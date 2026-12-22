/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/base64.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/base64.html), the sections are named by their ids.
#include <gtest/gtest.h>

#include "../test_common.hpp"

#if DATAFORGE_TEST_FULL_SUITE

// --8<-- [start:includes]
#include <iterator>
#include <string>
#include <string_view>

#include "dataforge/quark_push_iterator.hpp"
#include "dataforge/base_xx/base16.hpp"
#include "dataforge/base_xx/base64.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, base64_text)
{
    // --8<-- [start:text]
    std::string text;
    (quark_push_iterator{ int8 | base64, std::back_inserter(text) } << "foobar"sv).finish();
    // text == "Zm9vYmFy": a test vector of RFC 4648
    // --8<-- [end:text]
    EXPECT_EQ(text, "Zm9vYmFy"sv);
}

TEST(AlgorithmExamples, base64_padding)
{
    // --8<-- [start:padding]
    std::string text;
    (quark_push_iterator{ int8 | base64, std::back_inserter(text) } << "foobar"sv.substr(0, 4)).finish();
    // text == "Zm9vYg==": one byte is left after three
    // --8<-- [end:padding]
    EXPECT_EQ(text, "Zm9vYg=="sv);
}

TEST(AlgorithmExamples, base64_decode)
{
    // --8<-- [start:decode]
    std::string text;
    (quark_push_iterator{ base64 | int8, std::back_inserter(text) } << "Zm9vYg=="sv).finish();
    // text == "foob"
    // --8<-- [end:decode]
    EXPECT_EQ(text, "foob"sv);
}

TEST(AlgorithmExamples, base64_auth)
{
    // --8<-- [start:auth]
    std::string_view header = "Authorization: Basic dXNlcjpwYXNzd29yZA=="sv;

    std::string text;
    (quark_push_iterator{ base64 | int8, std::back_inserter(text) } << header.substr(21)).finish();
    // text == "user:password"
    // --8<-- [end:auth]
    EXPECT_EQ(text, "user:password"sv);
}

TEST(AlgorithmExamples, base64_dataurl)
{
    // --8<-- [start:dataurl]
    std::string_view url = "data:image/gif;base64,"
        "R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAICRAEAOw=="sv;

    std::string gif;   // in hex
    (quark_push_iterator{ base64 | int8 | base16u, std::back_inserter(gif) } << url.substr(22)).finish();
    // gif begins with "474946383961", "GIF89a"
    // --8<-- [end:dataurl]
    EXPECT_EQ(gif, "47494638396101000100800000000000FFFFFF21F90401000000002C00000000010001000002024401003B"sv);
}

TEST(AlgorithmExamples, base64_jwt)
{
    // --8<-- [start:jwt]
    std::string_view token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiIxMjM0NTY3ODkwIn0"sv;

    std::string text;
    (quark_push_iterator{ base64 | int8, std::back_inserter(text) } << token.substr(0, token.find('.'))).finish();
    // text == R"({"alg":"HS256","typ":"JWT"})"
    // --8<-- [end:jwt]
    EXPECT_EQ(text, "{\"alg\":\"HS256\",\"typ\":\"JWT\"}"sv);
}

#endif
