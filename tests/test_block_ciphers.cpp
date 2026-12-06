/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// block ciphers added after test_ciphers.cpp got too large for one object file
#include "test_common.hpp"
#include "test_cipher_utils.hpp"

#include "dataforge/ciphers/sm4.hpp"

#if DATAFORGE_TEST_FULL_SUITE

namespace dataforge {

using namespace std::literals::string_view_literals;

namespace {

// the SM4 block function without a mode, for the iterated examples
struct sm4_direct : sm4_cipher<sm4_direct>
{
    sm4_direct() : sm4_cipher<sm4_direct>{ 0 } {}
};

std::string sm4_iterate(std::string_view key_hex, std::string_view pt_hex, size_t count)
{
    sm4_direct c;
    c.expand_key(from_hex(key_hex));
    auto b = from_hex(pt_hex);
    uint_least32_t w[4];
    for (int i = 0; i < 4; ++i) w[i] = (uint_least32_t(b[4 * i]) << 24) | (uint_least32_t(b[4 * i + 1]) << 16) | (uint_least32_t(b[4 * i + 2]) << 8) | b[4 * i + 3];
    for (size_t n = 0; n < count; ++n) c.encrypt_block(w, w);
    for (int i = 0; i < 4; ++i) for (int j = 0; j < 4; ++j) b[4 * i + j] = static_cast<unsigned char>(w[i] >> (24 - 8 * j));
    return to_hex(b);
}

}

// SM4: GB/T 32907-2016 examples and the mode examples of draft-ribose-cfrg-sm4-10 (A.1, A.2);
// SM4-GCM: RFC 8998 A.1
void sm4_test()
{
    // A.1.1, A.1.2, A.1.4, A.1.5
    DATAFORGE_TEST(base16l | int8 | sm4(from_hex("0123456789abcdeffedcba9876543210"), ecb(padding_type::none)) / int8 | base16l,
        "0123456789abcdeffedcba9876543210"sv, "681edf34d206965e86b3e94f536e4246"sv);
    DATAFORGE_TEST(base16l | int8 / sm4(from_hex("0123456789abcdeffedcba9876543210"), ecb(padding_type::none)) | int8 | base16l,
        "681edf34d206965e86b3e94f536e4246"sv, "0123456789abcdeffedcba9876543210"sv);
    DATAFORGE_TEST(base16l | int8 | sm4(from_hex("fedcba98765432100123456789abcdef"), ecb(padding_type::none)) / int8 | base16l,
        "000102030405060708090a0b0c0d0e0f"sv, "f766678f13f01adeac1b3ea955adb594"sv);
    DATAFORGE_TEST(base16l | int8 / sm4(from_hex("fedcba98765432100123456789abcdef"), ecb(padding_type::none)) | int8 | base16l,
        "f766678f13f01adeac1b3ea955adb594"sv, "000102030405060708090a0b0c0d0e0f"sv);

    // A.1.3, A.1.6: 1,000,000 encryptions
    EXPECT_EQ(sm4_iterate("0123456789abcdeffedcba9876543210", "0123456789abcdeffedcba9876543210", 1000000), "595298c7c6fd271f0402f804c33d3f66");
    EXPECT_EQ(sm4_iterate("fedcba98765432100123456789abcdef", "000102030405060708090a0b0c0d0e0f", 1000000), "379a96d0a6a5a5060fb460c75d1879ed");

    // A.2: ECB, CBC, OFB, CFB, CTR
    struct mode_vector { cipher_mode_type cmt; std::string_view key, iv, pt, ct; };
    const mode_vector vectors[] = {
        { cipher_mode_type::ECB, "0123456789abcdeffedcba9876543210", "",
          "aaaaaaaabbbbbbbbccccccccddddddddeeeeeeeeffffffffaaaaaaaabbbbbbbb",
          "5ec8143de509cff7b5179f8f474b86192f1d305a7fb17df985f81c8482192304" },
        { cipher_mode_type::ECB, "fedcba98765432100123456789abcdef", "",
          "aaaaaaaabbbbbbbbccccccccddddddddeeeeeeeeffffffffaaaaaaaabbbbbbbb",
          "c5876897e4a59bbba72a10c83872245b12dd90bc2d200692b529a4155ac9e600" },
        { cipher_mode_type::CBC, "0123456789abcdeffedcba9876543210", "000102030405060708090a0b0c0d0e0f",
          "aaaaaaaabbbbbbbbccccccccddddddddeeeeeeeeffffffffaaaaaaaabbbbbbbb",
          "78ebb11cc40b0a48312aaeb2040244cb4cb7016951909226979b0d15dc6a8f6d" },
        { cipher_mode_type::CBC, "fedcba98765432100123456789abcdef", "000102030405060708090a0b0c0d0e0f",
          "aaaaaaaabbbbbbbbccccccccddddddddeeeeeeeeffffffffaaaaaaaabbbbbbbb",
          "0d3a6ddc2d21c698857215587b7bb59a91f2c147911a4144665e1fa1d40bae38" },
        { cipher_mode_type::OFB, "0123456789abcdeffedcba9876543210", "000102030405060708090a0b0c0d0e0f",
          "aaaaaaaabbbbbbbbccccccccddddddddeeeeeeeeffffffffaaaaaaaabbbbbbbb",
          "ac3236cb861dd316e6413b4e3c7524b71d01aca2487ca582cbf5463e6698539b" },
        { cipher_mode_type::OFB, "fedcba98765432100123456789abcdef", "000102030405060708090a0b0c0d0e0f",
          "aaaaaaaabbbbbbbbccccccccddddddddeeeeeeeeffffffffaaaaaaaabbbbbbbb",
          "5dcccd25a84ba16560d7f2658870684933fa16bd5cd9c856cacaa1e101897a97" },
        { cipher_mode_type::CFB, "0123456789abcdeffedcba9876543210", "000102030405060708090a0b0c0d0e0f",
          "aaaaaaaabbbbbbbbccccccccddddddddeeeeeeeeffffffffaaaaaaaabbbbbbbb",
          "ac3236cb861dd316e6413b4e3c7524b769d4c54ed433b9a0346009beb37b2b3f" },
        { cipher_mode_type::CFB, "fedcba98765432100123456789abcdef", "000102030405060708090a0b0c0d0e0f",
          "aaaaaaaabbbbbbbbccccccccddddddddeeeeeeeeffffffffaaaaaaaabbbbbbbb",
          "5dcccd25a84ba16560d7f265887068490d9b86ff20c3bfe115ffa02ca6192cc5" },
        { cipher_mode_type::CTR, "0123456789abcdeffedcba9876543210", "000102030405060708090a0b0c0d0e0f",
          "aaaaaaaaaaaaaaaabbbbbbbbbbbbbbbbccccccccccccccccddddddddddddddddeeeeeeeeeeeeeeeeffffffffffffffffaaaaaaaaaaaaaaaabbbbbbbbbbbbbbbb",
          "ac3236cb970cc20791364c395a1342d1a3cbc1878c6f30cd074cce385cdd70c7f234bc0e24c11980fd1286310ce37b926e02fcd0faa0baf38b2933851d824514" },
        { cipher_mode_type::CTR, "fedcba98765432100123456789abcdef", "000102030405060708090a0b0c0d0e0f",
          "aaaaaaaaaaaaaaaabbbbbbbbbbbbbbbbccccccccccccccccddddddddddddddddeeeeeeeeeeeeeeeeffffffffffffffffaaaaaaaaaaaaaaaabbbbbbbbbbbbbbbb",
          "5dcccd25b95ab07417a08512ee160e2f8f661521cbbab44cc87138445bc29e5c0ae0297205d62704173b21239b887f6c8cb5b800917a2488284bde9e16ea2906" },
    };
    for (auto const& v : vectors) {
        SCOPED_TRACE(static_cast<int>(v.cmt));
        auto key = from_hex(v.key);
        auto iv = from_hex(v.iv);
        block_cipher_mode mode{ v.cmt, iv, padding_type::none };
        DATAFORGE_TEST(base16l | int8 | sm4(key, mode) / int8 | base16l, v.pt, v.ct);
        DATAFORGE_TEST(base16l | int8 / sm4(key, mode) | int8 | base16l, v.ct, v.pt);
    }

    // RFC 8998 A.1: SM4-GCM
    {
        auto key = from_hex("0123456789abcdeffedcba9876543210");
        auto iv = from_hex("00001234567800000000abcd");
        auto aad = from_hex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        auto pt = "aaaaaaaaaaaaaaaabbbbbbbbbbbbbbbbccccccccccccccccddddddddddddddddeeeeeeeeeeeeeeeeffffffffffffffffeeeeeeeeeeeeeeeeaaaaaaaaaaaaaaaa"sv;
        auto ct = "17f399f08c67d5ee19d0dc9969c4bb7d5fd46fd3756489069157b282bb200735d82710ca5c22f0ccfa7cbf93d496ac15a56834cbcf98c397b4024a2691233b8d"
                  "83de3541e4c2b58177e065a9bf7b62ec"sv;
        DATAFORGE_TEST(base16l | int8 | sm4(key, gcm(iv, aad)) / int8 | base16l, pt, ct);
        DATAFORGE_TEST(base16l | int8 / sm4(key, gcm(iv, aad)) | int8 | base16l, ct, pt);
        auto bad = from_hex(ct);
        bad.back() ^= 1;
        CONV_PUSH_EXCEPTION_TEST(sm4(key, gcm(iv, aad)) | int8, bad, "authentication failed");
    }

    // padding and ciphertext stealing go through the common block cipher code; a round trip
    {
        auto key = from_hex("0123456789abcdeffedcba9876543210");
        auto iv = from_hex("000102030405060708090a0b0c0d0e0f");
        std::vector<unsigned char> pt(37);
        for (size_t i = 0; i < pt.size(); ++i) pt[i] = static_cast<unsigned char>(i * 13 + 5);
        for (auto mode : { cbc(iv, padding_type::pkcs), cbc(iv, padding_type::none), ecb(padding_type::none), ctr(iv), cfb(iv), ofb(iv) }) {
            auto ct = from_hex(push_chunked(int8 | sm4(key, mode) / int8, pt, 5));
            EXPECT_EQ(push_chunked(sm4(key, mode) | int8, ct, 7), to_hex(pt)) << static_cast<int>(mode.cmt);
        }
    }

    EXPECT_THROW_PREFIX((void)push_chunked(int8 | sm4(from_hex("0102"), ecb()) / int8, from_hex("00"), 1), "sm4: wrong key size");
}

}

#endif // DATAFORGE_TEST_FULL_SUITE
