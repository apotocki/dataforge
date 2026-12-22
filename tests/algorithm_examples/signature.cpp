/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/signature.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/signature.html), the sections are named by their ids.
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
#include "dataforge/hashes/sha2.hpp"
#include "dataforge/pubkey/curve25519.hpp"
#include "dataforge/pubkey/ecdsa.hpp"
#include "dataforge/pubkey/keys.hpp"
#include "dataforge/quark_push_iterator.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, signature_sign)
{
    // --8<-- [start:sign]
    auto const pem =
        "-----BEGIN PRIVATE KEY-----\n"
        "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC\n"
        "-----END PRIVATE KEY-----\n"sv;

    key_info const key = read_private_key(pem_decode(pem, "PRIVATE KEY"));

    std::string signature;
    (quark_push_iterator{ int8 | ed25519_sign(key.private_key) | base16l, std::back_inserter(signature) } << "The quick brown fox jumps over the lazy dog"sv).finish();
    // signature == "5215e868...0ec4fa09"
    // --8<-- [end:sign]
    EXPECT_EQ(signature, "5215e868a01e42e4c4cdd046de53e8501b108bb85bd19f477d8155255e7ded22dbf943530ed7a1f08743e901a25cbba15bd233370d1391e9fa0a46ae0ec4fa09"sv);
}

TEST(AlgorithmExamples, signature_verify)
{
    // --8<-- [start:verify]
    auto const pem =
        "-----BEGIN PUBLIC KEY-----\n"
        "MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=\n"
        "-----END PUBLIC KEY-----\n"sv;
    std::array<uint8_t, 64> const signature = {
        0x52, 0x15, 0xe8, 0x68, 0xa0, 0x1e, 0x42, 0xe4, 0xc4, 0xcd, 0xd0, 0x46, 0xde, 0x53, 0xe8, 0x50,
        0x1b, 0x10, 0x8b, 0xb8, 0x5b, 0xd1, 0x9f, 0x47, 0x7d, 0x81, 0x55, 0x25, 0x5e, 0x7d, 0xed, 0x22,
        0xdb, 0xf9, 0x43, 0x53, 0x0e, 0xd7, 0xa1, 0xf0, 0x87, 0x43, 0xe9, 0x01, 0xa2, 0x5c, 0xbb, 0xa1,
        0x5b, 0xd2, 0x33, 0x37, 0x0d, 0x13, 0x91, 0xe9, 0xfa, 0x0a, 0x46, 0xae, 0x0e, 0xc4, 0xfa, 0x09
    };

    key_info const key = read_public_key(pem_decode(pem, "PUBLIC KEY"));
    bool const ok = ed25519_verify_message(key.public_key, "The quick brown fox jumps over the lazy dog"sv, signature);
    std::string const result = ok ? "valid" : "not valid";
    // result == "valid"
    // --8<-- [end:verify]
    EXPECT_EQ(result, "valid"sv);
}

TEST(AlgorithmExamples, signature_ecdsa)
{
    // --8<-- [start:ecdsa]
    auto const pem =
        "-----BEGIN EC PRIVATE KEY-----\n"
        "MHcCAQEEIMmvqdhFunUWa1whV2ex1pNOUMPbNuibEnuKYisSD2choAoGCCqGSM49\n"
        "AwEHoUQDQgAEYP7UuiVanTHJYet0xjVtaMBJuJI7Yfps5mliLmDyn7Z5A/4QCLi8\n"
        "maQa6elWKLxk8vGyDC1+n1F3o8KU1EYimQ==\n"
        "-----END EC PRIVATE KEY-----\n"sv;

    key_info const key = read_private_key(pem_decode(pem, "EC PRIVATE KEY"));

    std::string signature;
    (quark_push_iterator{ int8 | ecdsa_sign(ec_p256, key.private_key, sha256) | base16l, std::back_inserter(signature) } << "sample"sv).finish();
    // signature == "30460221...843acda8"
    // --8<-- [end:ecdsa]
    EXPECT_EQ(signature, "3046022100efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716022100f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8"sv);
}

#endif
