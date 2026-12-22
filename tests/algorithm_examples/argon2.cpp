/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/argon2.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/argon2.html), the sections are named by their ids.
#include <gtest/gtest.h>

#include "../test_common.hpp"

#if DATAFORGE_TEST_FULL_SUITE

// --8<-- [start:includes]
#include <iterator>
#include <string>
#include <string_view>
#include <vector>

#include "dataforge/quark_push_iterator.hpp"
#include "dataforge/hashes/argon2.hpp"
#include "dataforge/base_xx/base16.hpp"
#include "dataforge/base_xx/base64.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, argon2_argon2id)
{
    // --8<-- [start:argon2id]
    std::string key;
    (quark_push_iterator{ int8 | argon2id("somesalt"sv, 3, 65536, 4, 32) | base16l, std::back_inserter(key) }
        << "password"sv).finish();
    // key == "661fefbd...adbecccd": t = 3, m = 64 MiB, p = 4
    // --8<-- [end:argon2id]
    EXPECT_EQ(key, "661fefbd6f29bcbc8f4646abc32a9d7a4645bb5c059537f8a5587f31adbecccd"sv);
}

TEST(AlgorithmExamples, argon2_part)
{
    // --8<-- [start:part]
    std::string_view file = "password=password;"sv;

    std::string key;
    quark_push_iterator it{ int8 | argon2id("somesalt"sv, 3, 65536, 4, 32) | base16l, std::back_inserter(key) };
    it << file.substr(9, 8);  // the selection: offset 9, size 8 - "password"
    it.finish();              // the key is derived here
    // key == "661fefbd...adbecccd"
    // --8<-- [end:part]
    EXPECT_EQ(key, "661fefbd6f29bcbc8f4646abc32a9d7a4645bb5c059537f8a5587f31adbecccd"sv);
}

TEST(AlgorithmExamples, argon2_command)
{
    // --8<-- [start:command]
    std::string key;
    (quark_push_iterator{ int8 | argon2i("somesalt"sv, 2, 65536, 4, 24) | base16l, std::back_inserter(key) }
        << "password"sv).finish();
    // key == "45d7ac72...9a24e6c6": argon2 somesalt -t 2 -m 16 -p 4 -l 24
    // --8<-- [end:command]
    EXPECT_EQ(key, "45d7ac72e76f242b20b77b9bf9bf9d5915894e669a24e6c6"sv);
}

TEST(AlgorithmExamples, argon2_stored)
{
    // --8<-- [start:stored]
    // $argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHQ$PL01a
    //     mPyeUuxG7H0vIr5X+qHkZvWnHmGBGXFYvh8z2E
    std::string_view stored = "PL01amPyeUuxG7H0vIr5X+qHkZvWnHmGBGXFYvh8z2E"sv;  // the last part: the key in Base64

    std::vector<unsigned char> key = argon2id("password"sv, "somesalt"sv, 2, 19456, 1, 32);
    std::string encoded;
    (quark_push_iterator{ int8 | base64, std::back_inserter(encoded) } << key).finish();
    bool const right = std::string_view{ encoded }.starts_with(stored);  // the stored one has no "=" at its end
    // --8<-- [end:stored]
    EXPECT_EQ(right ? stored : ""sv, "PL01amPyeUuxG7H0vIr5X+qHkZvWnHmGBGXFYvh8z2E"sv);
}

TEST(AlgorithmExamples, argon2_rfc9106)
{
    // --8<-- [start:rfc9106]
    std::string const password(32, '\x01'), salt(16, '\x02'), secret(8, '\x03'), ad(12, '\x04');

    std::string key;
    (quark_push_iterator{ int8 | argon2id(salt, 3, 32, 4, 32, secret, ad) | base16l, std::back_inserter(key) }
        << password).finish();
    // key == "0d640df5...6b01e659": RFC 9106, Argon2id
    // --8<-- [end:rfc9106]
    EXPECT_EQ(key, "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"sv);
}

TEST(AlgorithmExamples, argon2_empty)
{
    // --8<-- [start:empty]
    std::string key;
    quark_push_iterator{ int8 | argon2id("somesalt"sv, 3, 65536, 4, 32) | base16l, std::back_inserter(key) }.finish();
    // key == "5df1c636...366e07cc"
    // --8<-- [end:empty]
    EXPECT_EQ(key, "5df1c636d725da11667a10eef7efc4af287adf51ff2434d1b3234200366e07cc"sv);
}

#endif
