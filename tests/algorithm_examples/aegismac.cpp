/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/aegismac.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/aegismac.html), the sections are named by their ids.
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
#include "dataforge/ciphers/aegis.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, aegismac_rfc10032)
{
    // --8<-- [start:rfc10032]
    std::array<uint8_t, 16> const key = { 0x10, 0x01 };  // the other bytes are zeros
    std::array<uint8_t, 16> const nonce = { 0x10, 0x00, 0x02 };
    std::array<uint8_t, 35> const data = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
        0x20, 0x21, 0x22
    };

    std::string tag;
    (quark_push_iterator{ int8 | aegis128l_mac(key, nonce) | base16l, std::back_inserter(tag) } << std::span{ data }).finish();
    // tag == "9490e7c8...8377f2a3": RFC 10032, A.8.1
    // --8<-- [end:rfc10032]
    EXPECT_EQ(tag, "9490e7c89d420c9f37417fa625eb38e8cad53c5cbec55285e8499ea48377f2a3"sv);
}

TEST(AlgorithmExamples, aegismac_part)
{
    // --8<-- [start:part]
    std::array<uint8_t, 16> const key = { 0x10, 0x01 };  // the other bytes are zeros
    std::array<uint8_t, 16> const nonce = { 0x10, 0x00, 0x02 };
    std::array<uint8_t, 42> const file = {
        0xff, 0xff, 0xff, 0xff, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
        0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
        0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x21, 0x22, 0xff, 0xff, 0xff
    };

    std::string tag;
    quark_push_iterator it{ int8 | aegis128l_mac(key, nonce) | base16l, std::back_inserter(tag) };
    it << std::span{ file }.subspan(4, 35);  // the selection: offset 4, size 35
    it.finish();                             // the tag is written here
    // tag == "9490e7c8...8377f2a3"
    // --8<-- [end:part]
    EXPECT_EQ(tag, "9490e7c89d420c9f37417fa625eb38e8cad53c5cbec55285e8499ea48377f2a3"sv);
}

TEST(AlgorithmExamples, aegismac_tag16)
{
    // --8<-- [start:tag16]
    std::array<uint8_t, 16> const key = { 0x10, 0x01 };  // the other bytes are zeros
    std::array<uint8_t, 16> const nonce = { 0x10, 0x00, 0x02 };
    std::array<uint8_t, 35> const data = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
        0x20, 0x21, 0x22
    };

    std::string tag;
    (quark_push_iterator{ int8 | aegis128l_mac(key, nonce, 16) | base16l, std::back_inserter(tag) } << std::span{ data }).finish();
    // tag == "d3f09b28...921d7818": a 16-byte tag
    // --8<-- [end:tag16]
    EXPECT_EQ(tag, "d3f09b2842ad301687d6902c921d7818"sv);
}

TEST(AlgorithmExamples, aegismac_aegis256)
{
    // --8<-- [start:aegis256]
    std::array<uint8_t, 32> const key = { 0x10, 0x01 };  // the other bytes are zeros
    std::array<uint8_t, 32> const nonce = { 0x10, 0x00, 0x02 };
    std::array<uint8_t, 35> const data = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
        0x20, 0x21, 0x22
    };

    std::string tag;
    (quark_push_iterator{ int8 | aegis256_mac(key, nonce) | base16l, std::back_inserter(tag) } << std::span{ data }).finish();
    // tag == "a5c906ed...c2784126": RFC 10032, A.8.4
    // --8<-- [end:aegis256]
    EXPECT_EQ(tag, "a5c906ede3d69545c11e20afa360b221f936e946ed2dba3d7c75ad6dc2784126"sv);
}

TEST(AlgorithmExamples, aegismac_aegis128x2)
{
    // --8<-- [start:aegis128x2]
    std::array<uint8_t, 16> const key = { 0x10, 0x01 };  // the other bytes are zeros
    std::array<uint8_t, 16> const nonce = { 0x10, 0x00, 0x02 };
    std::array<uint8_t, 35> const data = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
        0x20, 0x21, 0x22
    };

    std::string tag;
    (quark_push_iterator{ int8 | aegis128x2_mac(key, nonce) | base16l, std::back_inserter(tag) } << std::span{ data }).finish();
    // tag == "afcba3fc...bccd959c": RFC 10032, A.8.2
    // --8<-- [end:aegis128x2]
    EXPECT_EQ(tag, "afcba3fc2d63c8d6c7f2d63f3ec8fbbbaf022e15ac120e78ffa7755abccd959c"sv);
}

TEST(AlgorithmExamples, aegismac_empty)
{
    // --8<-- [start:empty]
    std::array<uint8_t, 16> const key = { 0x10, 0x01 };  // the other bytes are zeros
    std::array<uint8_t, 16> const nonce = { 0x10, 0x00, 0x02 };

    std::string tag;
    quark_push_iterator{ int8 | aegis128l_mac(key, nonce) | base16l, std::back_inserter(tag) }.finish();
    // tag == "4e0a695d...e986aad3"
    // --8<-- [end:empty]
    EXPECT_EQ(tag, "4e0a695d48b41e4c091fe3b065661211b2d046c94538f05b2b23a34fe986aad3"sv);
}

#endif
