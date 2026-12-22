/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/pbkdf2.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/pbkdf2.html), the sections are named by their ids.
#include <gtest/gtest.h>

#include "../test_common.hpp"

#if DATAFORGE_TEST_FULL_SUITE

// --8<-- [start:includes]
#include <cstdint>
#include <iterator>
#include <string>
#include <string_view>

#include "dataforge/quark_push_iterator.hpp"
#include "dataforge/hashes/kdf.hpp"
#include "dataforge/hashes/sha1.hpp"
#include "dataforge/hashes/sha2.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, pbkdf2_rfc7914)
{
    // --8<-- [start:rfc7914]
    std::string key;
    (quark_push_iterator{ int8 | pbkdf2(sha256, "salt"sv, 1, 64) | base16l, std::back_inserter(key) }
        << "passwd"sv).finish();
    // key == "55ac046e...d3a19783": RFC 7914, section 11
    // --8<-- [end:rfc7914]
    EXPECT_EQ(key, "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783"sv);
}

TEST(AlgorithmExamples, pbkdf2_part)
{
    // --8<-- [start:part]
    std::string_view file = "password=passwd;"sv;

    std::string key;
    quark_push_iterator it{ int8 | pbkdf2(sha256, "salt"sv, 1, 64) | base16l, std::back_inserter(key) };
    it << file.substr(9, 6);   // the selection: offset 9, size 6 - "passwd"
    it.finish();               // the key is derived here
    // key == "55ac046e...d3a19783"
    // --8<-- [end:part]
    EXPECT_EQ(key, "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783"sv);
}

TEST(AlgorithmExamples, pbkdf2_iterations)
{
    // --8<-- [start:iterations]
    std::string key;
    (quark_push_iterator{ int8 | pbkdf2(sha256, "NaCl"sv, 80000, 64) | base16l, std::back_inserter(key) }
        << "Password"sv).finish();
    // key == "4ddcd8f6...97f33c8d": RFC 7914, section 11
    // --8<-- [end:iterations]
    EXPECT_EQ(key, "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56a1d425a1225833549adb841b51c9b3176a272bdebba1d078478f62b397f33c8d"sv);
}

TEST(AlgorithmExamples, pbkdf2_wpa2)
{
    // --8<-- [start:wpa2]
    std::string key;
    (quark_push_iterator{ int8 | pbkdf2(sha1, "IEEE"sv, 4096, 32) | base16l, std::back_inserter(key) }
        << "password"sv).finish();
    // key == "f42c6fc5...9710a12e": IEEE 802.11i
    // --8<-- [end:wpa2]
    EXPECT_EQ(key, "f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e"sv);
}

TEST(AlgorithmExamples, pbkdf2_bip39)
{
    // --8<-- [start:bip39]
    std::string key;
    (quark_push_iterator{ int8 | pbkdf2(sha512, "mnemonicTREZOR"sv, 2048, 64) | base16l, std::back_inserter(key) }
        << "abandon abandon abandon abandon abandon abandon "sv
        << "abandon abandon abandon abandon abandon about"sv).finish();
    // key == "c55257c3...e7463b04": the first vector of BIP-39
    // --8<-- [end:bip39]
    EXPECT_EQ(key, "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04"sv);
}

TEST(AlgorithmExamples, pbkdf2_empty)
{
    // --8<-- [start:empty]
    std::string key;
    quark_push_iterator{ int8 | pbkdf2(sha256, "salt"sv, 1, 64) | base16l, std::back_inserter(key) }.finish();
    // key == "f135c279...19171e09"
    // --8<-- [end:empty]
    EXPECT_EQ(key, "f135c27993baf98773c5cdb40a5706ce6a345cde61b000a67858650cd6a324d750bd4208531a69f9de12728cf5b1ec54b479fdc6c8211c2e24e19d5219171e09"sv);
}

#endif
