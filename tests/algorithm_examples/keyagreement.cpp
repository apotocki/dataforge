/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/keyagreement.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/keyagreement.html), the sections are named by their ids.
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
#include "dataforge/pubkey/curve25519.hpp"
#include "dataforge/pubkey/ecdsa.hpp"
#include "dataforge/pubkey/keys.hpp"
#include "dataforge/pubkey/sm2.hpp"
#include "dataforge/quark_push_iterator.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, keyagreement_x25519)
{
    // --8<-- [start:x25519]
    auto const alice =
        "-----BEGIN PRIVATE KEY-----\n"
        "MC4CAQAwBQYDK2VuBCIEIHcHbQpzGKV9PBbBclGyZkXfTC+H68CZKrF3+6UduSwq\n"
        "-----END PRIVATE KEY-----\n"sv;
    auto const bob =
        "-----BEGIN PUBLIC KEY-----\n"
        "MCowBQYDK2VuAyEA3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK08=\n"
        "-----END PUBLIC KEY-----\n"sv;

    key_info const own = read_private_key(pem_decode(alice, "PRIVATE KEY"));
    key_info const peer = read_public_key(pem_decode(bob, "PUBLIC KEY"));
    auto const secret = x25519(own.private_key, peer.public_key);

    std::string text;
    (quark_push_iterator{ int8 | base16l, std::back_inserter(text) } << secret).finish();
    // text == "4a5d9d5b...1e161742"
    // --8<-- [end:x25519]
    EXPECT_EQ(text, "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"sv);
}

TEST(AlgorithmExamples, keyagreement_ecdh)
{
    // --8<-- [start:ecdh]
    auto const own_pem =
        "-----BEGIN PRIVATE KEY-----\n"
        "MEECAQAwEwYHKoZIzj0CAQYIKoZIzj0DAQcEJzAlAgEBBCDIjwH1ENmsP3Ciktqi\n"
        "MW3lROmquK/oQEnGKpxXhi0UMw==\n"
        "-----END PRIVATE KEY-----\n"sv;
    auto const peer_pem =
        "-----BEGIN PUBLIC KEY-----\n"
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE0S37UonI1PgSCLcCcDmMNCKWlwoL\n"
        "zLdMc2/HVUSUv2NW+/PKNmzCPoFXhUwTxY1qrCPwRq2jD4NT508zA5hyqw==\n"
        "-----END PUBLIC KEY-----\n"sv;

    key_info const own = read_private_key(pem_decode(own_pem, "PRIVATE KEY"));
    key_info const peer = read_public_key(pem_decode(peer_pem, "PUBLIC KEY"));
    auto const secret = ecdh(ec_p256, own.private_key, peer.public_key);

    std::string text;
    (quark_push_iterator{ int8 | base16l, std::back_inserter(text) } << secret).finish();
    // text == "d6840f6b...4b9442de"
    // --8<-- [end:ecdh]
    EXPECT_EQ(text, "d6840f6b42f6edafd13116e0e12565202fef8e9ece7dce03812464d04b9442de"sv);
}

TEST(AlgorithmExamples, keyagreement_sm2)
{
    // --8<-- [start:sm2]
    auto const own_pem =
        "-----BEGIN PRIVATE KEY-----\n"
        "MEECAQAwEwYHKoZIzj0CAQYIKoEcz1UBgi0EJzAlAgEBBCBQo6kH9CEPdHm4p05n\n"
        "0i2As7LxcMSGduDw0MI9MZGPWg==\n"
        "-----END PRIVATE KEY-----\n"sv;
    auto const peer_pem =
        "-----BEGIN PUBLIC KEY-----\n"
        "MFkwEwYHKoZIzj0CAQYIKoEcz1UBgi0DQgAEYaQyIwuq269g/TsAeU+fWiS6LgBm\n"
        "tC68xWGnZ0HGKqtJ4F7QRcqX8cJq2qH78257rRvchbyfdB+FRL3jb5S+PQ==\n"
        "-----END PUBLIC KEY-----\n"sv;
    std::array<uint8_t, 32> const ephemeral = {
        0x1e, 0x52, 0x3f, 0x2a, 0x1e, 0x20, 0x51, 0x63, 0x6e, 0x00, 0xb8, 0x77, 0x87, 0x54, 0xb1, 0x98,
        0xfe, 0x2b, 0x1e, 0x7b, 0x31, 0x67, 0xfd, 0xdb, 0x1c, 0x6c, 0x00, 0xce, 0x40, 0x80, 0xc7, 0x2e
    };
    std::array<uint8_t, 65> const peer_ephemeral = {
        0x04, 0x78, 0x40, 0x5a, 0xc4, 0xb2, 0x9c, 0xe6, 0x22, 0x8e, 0xfc, 0x2e, 0x46, 0x07, 0xd8, 0x0c,
        0x39, 0xce, 0xf7, 0x09, 0xd1, 0x93, 0xa8, 0x86, 0xbf, 0xfe, 0x4e, 0x21, 0xf8, 0x0f, 0x56, 0x3d,
        0xe4, 0x1c, 0xb3, 0xcc, 0x0d, 0xec, 0xe1, 0x5b, 0x71, 0xf6, 0x98, 0x58, 0xdc, 0x1a, 0xc3, 0x2f,
        0xea, 0xfd, 0xe8, 0xd1, 0x83, 0xc0, 0xf0, 0xeb, 0xa9, 0xec, 0xd5, 0xbe, 0x20, 0xda, 0xca, 0xba,
        0xb0
    };

    key_info const own = read_private_key(pem_decode(own_pem, "PRIVATE KEY"));
    key_info const peer = read_public_key(pem_decode(peer_pem, "PUBLIC KEY"));
    sm2_key_exchange const exchange{ own.private_key, "ALICE123@YAHOO.COM", true, sm2_ephemeral_key, ephemeral };
    auto const result = exchange.compute(peer.public_key, "BILL456@YAHOO.COM", peer_ephemeral, 16);

    std::string text;
    (quark_push_iterator{ int8 | base16l, std::back_inserter(text) } << result.key).finish();
    // text == "de3134b550a38c99150f9175a308f1ec"
    // --8<-- [end:sm2]
    EXPECT_EQ(text, "de3134b550a38c99150f9175a308f1ec"sv);
}

#endif
