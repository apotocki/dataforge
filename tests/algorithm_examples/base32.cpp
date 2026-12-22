/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/base32.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/base32.html), the sections are named by their ids.
#include <gtest/gtest.h>

#include "../test_common.hpp"

#if DATAFORGE_TEST_FULL_SUITE

// --8<-- [start:includes]
#include <iterator>
#include <string>
#include <string_view>

#include "dataforge/quark_push_iterator.hpp"
#include "dataforge/base_xx/base16.hpp"
#include "dataforge/base_xx/base32.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, base32_text)
{
    // --8<-- [start:text]
    std::string text;
    (quark_push_iterator{ int8 | base32, std::back_inserter(text) } << "foobar"sv).finish();
    // text == "MZXW6YTBOI======": a test vector of RFC 4648
    // --8<-- [end:text]
    EXPECT_EQ(text, "MZXW6YTBOI======"sv);
}

TEST(AlgorithmExamples, base32_hex)
{
    // --8<-- [start:hex]
    std::string text;
    (quark_push_iterator{ int8 | base32hex, std::back_inserter(text) } << "foobar"sv).finish();
    // text == "CPNMUOJ1E8======": the RFC's base32hex
    // --8<-- [end:hex]
    EXPECT_EQ(text, "CPNMUOJ1E8======"sv);
}

TEST(AlgorithmExamples, base32_crockford)
{
    // --8<-- [start:crockford]
    std::string text;
    (quark_push_iterator{ int8 | base32cf, std::back_inserter(text) } << "foobar"sv).finish();
    // text == "CSQPYRK1E8": Crockford's digits
    // --8<-- [end:crockford]
    EXPECT_EQ(text, "CSQPYRK1E8"sv);
}

TEST(AlgorithmExamples, base32_typed)
{
    // --8<-- [start:typed]
    std::string text;
    (quark_push_iterator{ base32cf | int8, std::back_inserter(text) } << "csqp-yrkl"sv).finish();
    // text == "fooba": read as CSQPYRK1
    // --8<-- [end:typed]
    EXPECT_EQ(text, "fooba"sv);
}

TEST(AlgorithmExamples, base32_zbase32)
{
    // --8<-- [start:zbase32]
    std::string text;
    (quark_push_iterator{ int8 | zbase32, std::back_inserter(text) } << "foobar"sv).finish();
    // text == "c3zs6aubqe": small letters, no padding
    // --8<-- [end:zbase32]
    EXPECT_EQ(text, "c3zs6aubqe"sv);
}

TEST(AlgorithmExamples, base32_decode)
{
    // --8<-- [start:decode]
    std::string text;
    (quark_push_iterator{ base32 | int8, std::back_inserter(text) } << "MZXW6YTBOI======"sv).finish();
    // text == "foobar": the padding is needed
    // --8<-- [end:decode]
    EXPECT_EQ(text, "foobar"sv);
}

TEST(AlgorithmExamples, base32_secret)
{
    // --8<-- [start:secret]
    std::string_view uri = "secret=JBSWY3DPEHPK3PXP&issuer=me"sv;

    std::string key;   // in hex
    (quark_push_iterator{ base32 | int8 | base16u, std::back_inserter(key) } << uri.substr(7, 16)).finish();
    // key == "48656C6C6F21DEADBEEF": 10 bytes
    // --8<-- [end:secret]
    EXPECT_EQ(key, "48656C6C6F21DEADBEEF"sv);
}

#endif
