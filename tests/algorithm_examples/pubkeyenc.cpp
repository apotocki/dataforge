/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/pubkeyenc.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/pubkeyenc.html), the sections are named by their ids.
#include <gtest/gtest.h>

#include "../test_common.hpp"

#if DATAFORGE_TEST_FULL_SUITE

// --8<-- [start:includes]
#include <array>
#include <iterator>
#include <string>
#include <string_view>
#include <vector>

#include "dataforge/base_xx/base16.hpp"
#include "dataforge/pubkey/crypto_box.hpp"
#include "dataforge/pubkey/keys.hpp"
#include "dataforge/quark_push_iterator.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, pubkeyenc_sealed)
{
    // --8<-- [start:sealed]
    auto const pem =
        "-----BEGIN PRIVATE KEY-----\n"
        "MC4CAQAwBQYDK2VuBCIEIF2rCH5iSopLeeF/i4OADuZvO7EpJhi2/Rwviyf/iODr\n"
        "-----END PRIVATE KEY-----\n"sv;
    std::array<uint8_t, 91> const box = {
        0x65, 0x56, 0xd1, 0xf5, 0xe7, 0x45, 0x9e, 0xe8, 0x53, 0xa6, 0x69, 0x6e, 0x73, 0x20, 0x25, 0x9a,
        0x3a, 0x84, 0x01, 0xb8, 0x78, 0xa2, 0xf5, 0x79, 0xd7, 0xcf, 0xce, 0xbb, 0x84, 0x48, 0x12, 0x4e,
        0xc7, 0x6c, 0xb9, 0x7c, 0xc8, 0x78, 0x38, 0x2e, 0xab, 0xc5, 0xa7, 0x0a, 0x44, 0x39, 0x28, 0x6a,
        0xec, 0xd8, 0x19, 0xb1, 0x96, 0x72, 0xf8, 0x27, 0x01, 0x21, 0x1c, 0x04, 0x61, 0x7d, 0x8b, 0x79,
        0x3f, 0x8b, 0x7b, 0x43, 0x44, 0x12, 0x2f, 0xfd, 0x19, 0x64, 0x78, 0x73, 0x43, 0xf9, 0x31, 0x3e,
        0x9c, 0x6d, 0x42, 0x4d, 0xf4, 0xdf, 0x8f, 0xf2, 0x29, 0xd4, 0x09
    };

    key_info const key = read_private_key(pem_decode(pem, "PRIVATE KEY"));
    auto const message = crypto_box_seal_open(box, x25519_public_key(key.private_key), key.private_key);
    std::string const text(message.begin(), message.end());
    // text == "The quick brown fox jumps over the lazy dog"
    // --8<-- [end:sealed]
    EXPECT_EQ(text, "The quick brown fox jumps over the lazy dog"sv);
}

TEST(AlgorithmExamples, pubkeyenc_box)
{
    // --8<-- [start:box]
    auto const alice =
        "-----BEGIN PRIVATE KEY-----\n"
        "MC4CAQAwBQYDK2VuBCIEIHcHbQpzGKV9PBbBclGyZkXfTC+H68CZKrF3+6UduSwq\n"
        "-----END PRIVATE KEY-----\n"sv;
    auto const bob =
        "-----BEGIN PUBLIC KEY-----\n"
        "MCowBQYDK2VuAyEA3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK08=\n"
        "-----END PUBLIC KEY-----\n"sv;
    std::array<uint8_t, 24> const nonce = {
        0x69, 0x69, 0x6e, 0xe9, 0x55, 0xb6, 0x2b, 0x73, 0xcd, 0x62, 0xbd, 0xa8, 0x75, 0xfc, 0x73, 0xd6,
        0x82, 0x19, 0xe0, 0x03, 0x6b, 0x7a, 0x0b, 0x37
    };

    key_info const own = read_private_key(pem_decode(alice, "PRIVATE KEY"));
    key_info const peer = read_public_key(pem_decode(bob, "PUBLIC KEY"));
    auto const box = crypto_box_easy("The quick brown fox jumps over the lazy dog"sv, nonce, peer.public_key, own.private_key);

    std::string text;
    (quark_push_iterator{ int8 | base16l, std::back_inserter(text) } << box).finish();
    // text == "4a28949b...41330fbf"
    // --8<-- [end:box]
    EXPECT_EQ(text, "4a28949b164b8560c971917f03c352b764f6017a059c89c566a221deb66014957c7493ad305a30007f29532830f777e24d565bbfca1be441330fbf"sv);
}

#endif
