/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/gost94.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true.
#include <gtest/gtest.h>

#include "../test_common.hpp"

#if DATAFORGE_TEST_FULL_SUITE

// --8<-- [start:includes]
#include <iterator>
#include <string>
#include <string_view>

#include "dataforge/quark_push_iterator.hpp"
#include "dataforge/hashes/gost.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, gost94_message)
{
    // --8<-- [start:message]
    std::string hash;
    (quark_push_iterator{ int8 | gost | base16l, std::back_inserter(hash) }
        << "This is message, length=32 bytes"sv).finish();
    // hash == "b1c466d3...a637fffa": an example of the standard, its parameter set
    // --8<-- [end:message]
    EXPECT_EQ(hash, "b1c466d37519b82e8319819ff32595e047a28cb6f83eff1c6916a815a637fffa"sv);
}

TEST(AlgorithmExamples, gost94_cryptopro)
{
    // --8<-- [start:cryptopro]
    std::string hash;
    (quark_push_iterator{ int8 | gost_cpro | base16l, std::back_inserter(hash) }
        << "The quick brown fox jumps over the lazy dog"sv).finish();
    // hash == "9004294a...65830a76": the CryptoPro parameter set
    // --8<-- [end:cryptopro]
    EXPECT_EQ(hash, "9004294a361a508c586fe53d1f1b02746765e71b765472786e4770d565830a76"sv);
}

TEST(AlgorithmExamples, gost94_empty)
{
    // --8<-- [start:empty]
    std::string hash;
    quark_push_iterator{ int8 | gost | base16l, std::back_inserter(hash) }.finish();
    // hash == "ce85b99c...49490f8d": the hash of an empty file
    // --8<-- [end:empty]
    EXPECT_EQ(hash, "ce85b99cc46752fffee35cab9a7b0278abb4c2d2055cff685af4912c49490f8d"sv);
}

#endif
