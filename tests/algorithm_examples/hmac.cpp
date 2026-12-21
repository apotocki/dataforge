/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/hmac.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/hmac.html), the sections are named by their ids.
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
#include "dataforge/hashes/hmac.hpp"
#include "dataforge/hashes/sha2.hpp"
#include "dataforge/hashes/md5.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, hmac_jefe)
{
    // --8<-- [start:jefe]
    std::string tag;
    (quark_push_iterator{ int8 | hmac(sha256, "Jefe"sv) | base16l, std::back_inserter(tag) }
        << "what do ya want for nothing?"sv).finish();
    // tag == "5bdcc146...64ec3843": RFC 4231, test case 2
    // --8<-- [end:jefe]
    EXPECT_EQ(tag, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"sv);
}

TEST(AlgorithmExamples, hmac_hithere)
{
    // --8<-- [start:hithere]
    std::array<uint8_t, 20> key;
    key.fill(0x0b);

    std::string tag;
    (quark_push_iterator{ int8 | hmac(sha256, std::span{ key }) | base16l, std::back_inserter(tag) } << "Hi There"sv).finish();
    // tag == "b0344c61...2e32cff7": RFC 4231, test case 1
    // --8<-- [end:hithere]
    EXPECT_EQ(tag, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"sv);
}

TEST(AlgorithmExamples, hmac_part)
{
    // --8<-- [start:part]
    std::string_view file = "Message: Hi There."sv;
    std::array<uint8_t, 20> key;
    key.fill(0x0b);

    std::string tag;
    quark_push_iterator it{ int8 | hmac(sha256, std::span{ key }) | base16l, std::back_inserter(tag) };
    it << file.substr(9, 8);   // the selection: offset 9, size 8 - "Hi There"
    it.finish();               // the tag is written here
    // tag == "b0344c61...2e32cff7"
    // --8<-- [end:part]
    EXPECT_EQ(tag, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"sv);
}

TEST(AlgorithmExamples, hmac_sha512)
{
    // --8<-- [start:sha512]
    std::string tag;
    (quark_push_iterator{ int8 | hmac(sha512, "Jefe"sv) | base16l, std::back_inserter(tag) }
        << "what do ya want for nothing?"sv).finish();
    // tag == "164b7a7b...38bce737": HMAC-SHA512, a 64-byte tag
    // --8<-- [end:sha512]
    EXPECT_EQ(tag, "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737"sv);
}

TEST(AlgorithmExamples, hmac_md5)
{
    // --8<-- [start:md5]
    std::string tag;
    (quark_push_iterator{ int8 | hmac(md5, "Jefe"sv) | base16l, std::back_inserter(tag) }
        << "what do ya want for nothing?"sv).finish();
    // tag == "750c783e...0a5db738": HMAC-MD5, RFC 2202
    // --8<-- [end:md5]
    EXPECT_EQ(tag, "750c783e6ab0b503eaa86e310a5db738"sv);
}

TEST(AlgorithmExamples, hmac_longkey)
{
    // --8<-- [start:longkey]
    std::array<uint8_t, 131> key;
    key.fill(0xaa); // longer than SHA-256's 64-byte block: hashed first

    std::string tag;
    (quark_push_iterator{ int8 | hmac(sha256, std::span{ key }) | base16l, std::back_inserter(tag) }
        << "Test Using Larger Than Block-Size Key - Hash Key First"sv).finish();
    // tag == "60e43159...0ee37f54": RFC 4231, test case 6
    // --8<-- [end:longkey]
    EXPECT_EQ(tag, "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"sv);
}

TEST(AlgorithmExamples, hmac_empty)
{
    // --8<-- [start:empty]
    std::string tag;
    quark_push_iterator{ int8 | hmac(sha256, "Jefe"sv) | base16l, std::back_inserter(tag) }.finish();
    // tag == "923598ca...4506dd30": the tag of an empty message
    // --8<-- [end:empty]
    EXPECT_EQ(tag, "923598ca6d64af2a5dba79dcd021a8a0fe5c5f557519adaaf0ad532d4506dd30"sv);
}

#endif
