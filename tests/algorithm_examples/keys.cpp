/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/keys.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/keys.html), the sections are named by their ids.
#include <gtest/gtest.h>

#include "../test_common.hpp"

#if DATAFORGE_TEST_FULL_SUITE

// --8<-- [start:includes]
#include <iterator>
#include <string>
#include <string_view>
#include <vector>

#include "dataforge/pubkey/encrypted_key.hpp"
#include "dataforge/pubkey/keys.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, keys_public)
{
    // --8<-- [start:public]
    auto const pem =
        "-----BEGIN PRIVATE KEY-----\n"
        "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC\n"
        "-----END PRIVATE KEY-----\n"sv;

    key_info const key = read_private_key(pem_decode(pem, "PRIVATE KEY"));
    // key.algorithm == "ed25519"
    std::string const text = public_key_to_pem(ed25519_key, key.public_key);
    // text == "-----BEGIN PUBLIC KEY-----\n..."
    // --8<-- [end:public]
    EXPECT_EQ(text, "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=\n-----END PUBLIC KEY-----\n"sv);
}

TEST(AlgorithmExamples, keys_convert)
{
    // --8<-- [start:convert]
    auto const pem =
        "-----BEGIN EC PRIVATE KEY-----\n"
        "MHcCAQEEIMmvqdhFunUWa1whV2ex1pNOUMPbNuibEnuKYisSD2choAoGCCqGSM49\n"
        "AwEHoUQDQgAEYP7UuiVanTHJYet0xjVtaMBJuJI7Yfps5mliLmDyn7Z5A/4QCLi8\n"
        "maQa6elWKLxk8vGyDC1+n1F3o8KU1EYimQ==\n"
        "-----END EC PRIVATE KEY-----\n"sv;

    key_info const key = read_private_key(pem_decode(pem, "EC PRIVATE KEY"));
    // key.algorithm == "p256"
    std::string const text = private_key_to_pem(ec_p256, key.private_key);
    // text == "-----BEGIN PRIVATE KEY-----\n..."
    // --8<-- [end:convert]
    EXPECT_EQ(text, "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgya+p2EW6dRZrXCFX\nZ7HWk05Qw9s26JsSe4piKxIPZyGhRANCAARg/tS6JVqdMclh63TGNW1owEm4kjth\n+mzmaWIuYPKftnkD/hAIuLyZpBrp6VYovGTy8bIMLX6fUXejwpTURiKZ\n-----END PRIVATE KEY-----\n"sv);
}

TEST(AlgorithmExamples, keys_decrypt)
{
    // --8<-- [start:decrypt]
    auto const pem =
        "-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
        "MIGjMF8GCSqGSIb3DQEFDTBSMDEGCSqGSIb3DQEFDDAkBBCdld6uzje4re96XUf6\n"
        "PKSGAgIIADAMBggqhkiG9w0CCQUAMB0GCWCGSAFlAwQBKgQQQsT4pUAMIldUjBqL\n"
        "HEILLARAq3OhkVA/LZEYdI9I0zwnygIxLV3b6HwXwrQM5RPHbEQKyU+tdaEs8YQ4\n"
        "ceMNDs73Xm19Wcbhct4BJXULguLG3Q==\n"
        "-----END ENCRYPTED PRIVATE KEY-----\n"sv;

    auto const der = decrypt_private_key(pem_decode(pem, "ENCRYPTED PRIVATE KEY"), "password"sv);
    std::string const text = pem_encode("PRIVATE KEY", der);
    // text == "-----BEGIN PRIVATE KEY-----\n..."
    // --8<-- [end:decrypt]
    EXPECT_EQ(text, "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC\n-----END PRIVATE KEY-----\n"sv);
}

#endif
