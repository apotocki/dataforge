/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/streebog.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/streebog.html), the sections are named by their ids.
#include <gtest/gtest.h>

#include "../test_common.hpp"

#if DATAFORGE_TEST_FULL_SUITE

// --8<-- [start:includes]
#include <iterator>
#include <string>
#include <string_view>

#include "dataforge/quark_push_iterator.hpp"
#include "dataforge/hashes/streebog.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, streebog_m1)
{
    // --8<-- [start:m1]
    std::string hash;
    (quark_push_iterator{ int8 | streebog256 | base16l, std::back_inserter(hash) }
        << "012345678901234567890123456789012345678901234567890123456789012"sv).finish();
    // hash == "9d151eef...e57b5500": the bytes in order (the standard prints the number 00557be5...ef1e159d)
    // --8<-- [end:m1]
    EXPECT_EQ(hash, "9d151eefd8590b89daa6ba6cb74af9275dd051026bb149a452fd84e5e57b5500"sv);
}

TEST(AlgorithmExamples, streebog_part)
{
    // --8<-- [start:part]
    std::string_view file = "M1 = 012345678901234567890123456789012345678901234567890123456789012;"sv;

    std::string hash;
    quark_push_iterator it{ int8 | streebog256 | base16l, std::back_inserter(hash) };
    it << file.substr(5, 63);  // the selection: offset 5, size 63 - the digits
    it.finish();               // the hash is written here
    // hash == "9d151eef...e57b5500"
    // --8<-- [end:part]
    EXPECT_EQ(hash, "9d151eefd8590b89daa6ba6cb74af9275dd051026bb149a452fd84e5e57b5500"sv);
}

TEST(AlgorithmExamples, streebog_m1bits512)
{
    // --8<-- [start:m1bits512]
    std::string hash;
    (quark_push_iterator{ int8 | streebog512 | base16l, std::back_inserter(hash) }
        << "012345678901234567890123456789012345678901234567890123456789012"sv).finish();
    // hash == "1b54d01a...c1646f48": Streebog-512, a hash of its own
    // --8<-- [end:m1bits512]
    EXPECT_EQ(hash, "1b54d01a4af5b9d5cc3d86d68d285462b19abc2475222f35c085122be4ba1ffa00ad30f8767b3a82384c6574f024c311e2a481332b08ef7f41797891c1646f48"sv);
}

TEST(AlgorithmExamples, streebog_m2)
{
    // --8<-- [start:m2]
    std::string_view tale = // a line of the Tale of Igor's Campaign in Windows-1251
        "\xd1\xe5\x20\xe2\xe5\xf2\xf0\xe8\x2c\x20\xd1\xf2\xf0\xe8\xe1\xee\xe6\xe8\x20\xe2\xed\xf3\xf6\xe8"
        "\x2c\x20\xe2\xe5\xfe\xf2\xfa\x20\xf1\x20\xec\xee\xf0\xff\x20\xf1\xf2\xf0\xe5\xeb\xe0\xec\xe8\x20"
        "\xed\xe0\x20\xf5\xf0\xe0\xe1\xf0\xfb\xff\x20\xef\xeb\xfa\xea\xfb\x20\xc8\xe3\xee\xf0\xe5\xe2\xfb"sv;

    std::string hash;
    (quark_push_iterator{ int8 | streebog256 | base16l, std::back_inserter(hash) } << tale).finish();
    // hash == "9dd2fe4e...557e8f50"
    // --8<-- [end:m2]
    EXPECT_EQ(hash, "9dd2fe4e90409e5da87f53976d7405b0c0cac628fc669a741d50063c557e8f50"sv);
}

TEST(AlgorithmExamples, streebog_empty)
{
    // --8<-- [start:empty]
    std::string hash;
    quark_push_iterator{ int8 | streebog256 | base16l, std::back_inserter(hash) }.finish();
    // hash == "3f539a21...8d9ce1bb": the hash of an empty file
    // --8<-- [end:empty]
    EXPECT_EQ(hash, "3f539a213e97c802cc229d474c6aa32a825a360b2a933a949fd925208d9ce1bb"sv);
}

#endif
