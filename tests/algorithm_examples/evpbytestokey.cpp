/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/evpbytestokey.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/evpbytestokey.html), the sections are named by their ids.
#include <gtest/gtest.h>

#include "../test_common.hpp"

#if DATAFORGE_TEST_FULL_SUITE

// --8<-- [start:includes]
#include <array>
#include <cstdint>
#include <iterator>
#include <string>
#include <string_view>

#include "dataforge/quark_push_iterator.hpp"
#include "dataforge/hashes/evp_kdf.hpp"
#include "dataforge/hashes/md5.hpp"
#include "dataforge/hashes/sha2.hpp"
#include "dataforge/ciphers/aes.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, evpbytestokey_openssl)
{
    // --8<-- [start:openssl]
    std::array<uint8_t, 8> const salt = { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };
    evp_key_iv const r = evp_bytes_to_key(sha256, "password"sv, salt, 1, 32, 16);  // count 1, a key of 32 bytes, an IV of 16

    std::string key, vec;
    (quark_push_iterator{ int8 | base16u, std::back_inserter(key) } << r.key).finish();
    (quark_push_iterator{ int8 | base16u, std::back_inserter(vec) } << r.iv).finish();
    std::string const report = key + " " + vec;
    // --8<-- [end:openssl]
    EXPECT_EQ(report, "2435177F1410536BAAD2ACC155C0F94783D58384573CB0F72157443606285D3F F96EFC044E0F1613BF324245C95E7411"sv);
}

TEST(AlgorithmExamples, evpbytestokey_part)
{
    // --8<-- [start:part]
    std::array<uint8_t, 8> const salt = { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };
    std::string_view file = "password=password;"sv;
    evp_key_iv const r = evp_bytes_to_key(sha256, file.substr(9, 8), salt, 1, 32, 16);  // the selection: "password"

    std::string key, vec;
    (quark_push_iterator{ int8 | base16u, std::back_inserter(key) } << r.key).finish();
    (quark_push_iterator{ int8 | base16u, std::back_inserter(vec) } << r.iv).finish();
    std::string const report = key + " " + vec;
    // --8<-- [end:part]
    EXPECT_EQ(report, "2435177F1410536BAAD2ACC155C0F94783D58384573CB0F72157443606285D3F F96EFC044E0F1613BF324245C95E7411"sv);
}

TEST(AlgorithmExamples, evpbytestokey_file)
{
    // --8<-- [start:file]
    // openssl enc -aes-256-cbc -k "pass phrase": "Salted__", the salt, the encrypted data
    std::array<uint8_t, 64> const file = {
        0x53, 0x61, 0x6c, 0x74, 0x65, 0x64, 0x5f, 0x5f, 0x3c, 0x99, 0x2c, 0xb0, 0x52, 0x80, 0x9c, 0xdc,
        0xf2, 0x28, 0x8c, 0xf6, 0x27, 0xa7, 0x7a, 0x92, 0xe7, 0x3d, 0xea, 0x34, 0xaf, 0x27, 0x30, 0xc5,
        0x7a, 0x72, 0x78, 0x18, 0x35, 0x40, 0x91, 0xfa, 0x78, 0x37, 0x2d, 0x20, 0x5a, 0x6c, 0x7c, 0xa9,
        0x14, 0xde, 0x94, 0xba, 0xeb, 0x5e, 0xa4, 0x41, 0x0b, 0xc7, 0x0e, 0xd6, 0x38, 0xca, 0xc0, 0x04
    };
    openssl_salted_data const parts = openssl_salted_split(file);  // parts.salt, parts.payload
    evp_key_iv const r = evp_bytes_to_key(sha256, "pass phrase"sv, parts.salt, 1, 32, 16);

    std::string text;
    (quark_push_iterator{ int8 / aes(128, r.key, cbc(r.iv, padding_type::pkcs)) | int8, std::back_inserter(text) }
        << parts.payload).finish();
    // --8<-- [end:file]
    EXPECT_EQ(text, "The quick brown fox jumps over the lazy dog.\n"sv);
}

TEST(AlgorithmExamples, evpbytestokey_md5)
{
    // --8<-- [start:md5]
    std::array<uint8_t, 8> const salt = { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };
    evp_key_iv const r = evp_bytes_to_key(md5, "password"sv, salt, 1, 32, 16);  // MD5

    std::string key, vec;
    (quark_push_iterator{ int8 | base16u, std::back_inserter(key) } << r.key).finish();
    (quark_push_iterator{ int8 | base16u, std::back_inserter(vec) } << r.iv).finish();
    std::string const report = key + " " + vec;
    // --8<-- [end:md5]
    EXPECT_EQ(report, "E7B0971E52CA5CC8D0539FB3412F6316F7BA2E6EE293D9F3457B99436B51CE02 8D450E2ED75A84A923D4EAC9FE49226B"sv);
}

TEST(AlgorithmExamples, evpbytestokey_des3)
{
    // --8<-- [start:des3]
    std::array<uint8_t, 8> const salt = { 0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18 };
    evp_key_iv const r = evp_bytes_to_key(md5, "test"sv, salt, 1, 24, 8);  // a key of 24 bytes, an IV of 8

    std::string key, vec;
    (quark_push_iterator{ int8 | base16u, std::back_inserter(key) } << r.key).finish();
    (quark_push_iterator{ int8 | base16u, std::back_inserter(vec) } << r.iv).finish();
    std::string const report = key + " " + vec;
    // --8<-- [end:des3]
    EXPECT_EQ(report, "721D3B137EA12943732AC5B8B3A1E3EB996A724CB0AC45DA F34DE0637BE813CE"sv);
}

TEST(AlgorithmExamples, evpbytestokey_nosalt)
{
    // --8<-- [start:nosalt]
    evp_key_iv const r = evp_bytes_to_key(md5, "password"sv, {}, 1, 16, 16);  // -nosalt

    std::string key, vec;
    (quark_push_iterator{ int8 | base16u, std::back_inserter(key) } << r.key).finish();
    (quark_push_iterator{ int8 | base16u, std::back_inserter(vec) } << r.iv).finish();
    std::string const report = key + " " + vec;
    // --8<-- [end:nosalt]
    EXPECT_EQ(report, "5F4DCC3B5AA765D61D8327DEB882CF99 2B95990A9151374ABD8FF8C5A7A0FE08"sv);
}

TEST(AlgorithmExamples, evpbytestokey_empty)
{
    // --8<-- [start:empty]
    std::array<uint8_t, 8> const salt = { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };
    evp_key_iv const r = evp_bytes_to_key(sha256, ""sv, salt, 1, 32, 16);  // an empty password

    std::string key, vec;
    (quark_push_iterator{ int8 | base16u, std::back_inserter(key) } << r.key).finish();
    (quark_push_iterator{ int8 | base16u, std::back_inserter(vec) } << r.iv).finish();
    std::string const report = key + " " + vec;
    // --8<-- [end:empty]
    EXPECT_EQ(report, "66840DDA154E8A113C31DD0AD32F7F3A366A80E8136979D8F5A101D3D29D6F72 1392772D65AAA92EA1D222E7F8B47618"sv);
}

#endif
