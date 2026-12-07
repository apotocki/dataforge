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
#include "dataforge/ciphers/camellia.hpp"
#include "dataforge/ciphers/aria.hpp"
#include "dataforge/ciphers/seed.hpp"
#include "dataforge/ciphers/twofish.hpp"
#include "dataforge/ciphers/serpent.hpp"
#include "dataforge/ciphers/cast5.hpp"
#include "dataforge/ciphers/idea.hpp"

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

// the CAST-128 block function without a mode, for the RFC 2144 B.2 maintenance test
struct cast5_direct : cast5_cipher<cast5_direct>
{
    cast5_direct() : cast5_cipher<cast5_direct>{ 0 } {}
};

// encrypt(d, k) of RFC 2144 B.2: the 8-byte half at d, in place, under the 16-byte key k
void cast5_encrypt_half(unsigned char* d, const unsigned char* k)
{
    cast5_direct c;
    c.expand_key(std::span{ k, 16 });
    uint_least32_t w[2];
    for (int i = 0; i < 2; ++i) w[i] = (uint_least32_t(d[4 * i]) << 24) | (uint_least32_t(d[4 * i + 1]) << 16) | (uint_least32_t(d[4 * i + 2]) << 8) | d[4 * i + 3];
    c.encrypt_block(w, w);
    for (int i = 0; i < 2; ++i) for (int j = 0; j < 4; ++j) d[4 * i + j] = static_cast<unsigned char>(w[i] >> (24 - 8 * j));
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

// Camellia: RFC 3713 Appendix A (128, 192, 256-bit keys) and RFC 5528 Camellia-CTR (the counter
// block is nonce || IV || 32-bit counter from 1)
void camellia_test()
{
    struct ecb_vector { std::string_view key, pt, ct; };
    const ecb_vector ecb_vectors[] = {
        { "0123456789abcdeffedcba9876543210", "0123456789abcdeffedcba9876543210", "67673138549669730857065648eabe43" },
        { "0123456789abcdeffedcba98765432100011223344556677", "0123456789abcdeffedcba9876543210", "b4993401b3e996f84ee5cee7d79b09b9" },
        { "0123456789abcdeffedcba987654321000112233445566778899aabbccddeeff", "0123456789abcdeffedcba9876543210", "9acc237dff16d76c20ef7c919e3a7509" },
    };
    for (auto const& v : ecb_vectors) {
        SCOPED_TRACE(v.key);
        auto key = from_hex(v.key);
        DATAFORGE_TEST(base16l | int8 | camellia(key, ecb(padding_type::none)) / int8 | base16l, v.pt, v.ct);
        DATAFORGE_TEST(base16l | int8 / camellia(key, ecb(padding_type::none)) | int8 | base16l, v.ct, v.pt);
    }

    struct ctr_vector { std::string_view key, counter_block, pt, ct; };
    const ctr_vector ctr_vectors[] = {
        { "ae6852f8121067cc4bf7a5765577f39e", "00000030000000000000000000000001",
          "53696e676c6520626c6f636b206d7367",
          "d09dc29a8214619a20877c76db1f0b3f" },
        { "7e24067817fae0d743d6ce1f32539163", "006cb6dbc0543b59da48d90b00000001",
          "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
          "dbf3c78dc08396d4da7c907765bbcb442b8e8e0f31f0dca72c7417e35360e048" },
        { "7691be035e5020a8ac6e618529f9a0dc", "00e0017b27777f3f4a1786f000000001",
          "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20212223",
          "b19d1fcdcb75eb882f849ce24d85cf739ce64b2b5c9d73f14f2d5d9dce9889cddf508696" },
        { "16af5b145fc9f579c175f93e3bfb0eed863d06ccfdb78515", "0000004836733c147d6d93cb00000001",
          "53696e676c6520626c6f636b206d7367",
          "2379399e8a8d2b2b16702fc78b9e9696" },
        { "7c5cb2401b3dc33c19e7340819e0f69c678c3db8e6f6a91a", "0096b03b020c6eadc2cb500d00000001",
          "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
          "7def34f7a5d0e415674b7ffcae67c75dd018b86ff23051e056392a99f35a4ced" },
        { "02bf391ee8ecb159b959617b0965279bf59b60a786d3e0fe", "0007bdfd5cbd60278dcc091200000001",
          "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20212223",
          "5710e556e1487a20b5ac0e73f19e4e7876f37fdc91b1ef4d4dade8e666a64d0ed557ab57" },
        { "776beff2851db06f4c8a0542c8696f6c6a81af1eec96b4d37fc1d689e6c1c104", "00000060db5672c97aa8f0b200000001",
          "53696e676c6520626c6f636b206d7367",
          "3401f9c8247effcebd6994714c1bbb11" },
        { "f6d66d6bd52d59bb0796365879eff886c66dd51a5b6a99744b50590c87a23884", "00faac24c1585ef15a43d87500000001",
          "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
          "d6c30392246f7808a83c2b22a8839e45e51cd48a1cdf406ebc9cc2d3ab834108" },
        { "ff7a617ce69148e4f1726e2f43581de2aa62d9f805532edff1eed687fb54153d", "001cc5b751a51d70a1c1114800000001",
          "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20212223",
          "a4da23fce6a5ffaa6d64ae9a0652a42cd161a34b65f9679f75c01f101f71276f15ef0d8d" },
    };
    for (auto const& v : ctr_vectors) {
        SCOPED_TRACE(v.key);
        auto key = from_hex(v.key);
        auto iv = from_hex(v.counter_block);
        DATAFORGE_TEST(base16l | int8 | camellia(key, ctr(iv)) / int8 | base16l, v.pt, v.ct);
        DATAFORGE_TEST(base16l | int8 / camellia(key, ctr(iv)) | int8 | base16l, v.ct, v.pt);
    }

    // round trips through the other modes and GCM
    for (auto const& v : ecb_vectors) {
        auto key = from_hex(v.key);
        auto iv = from_hex("000102030405060708090a0b0c0d0e0f");
        std::vector<unsigned char> pt(53);
        for (size_t i = 0; i < pt.size(); ++i) pt[i] = static_cast<unsigned char>(i * 31 + 7);
        for (auto mode : { cbc(iv, padding_type::pkcs), cbc(iv, padding_type::none), ecb(padding_type::none), pcbc(iv, padding_type::pkcs), cfb(iv), ofb(iv) }) {
            auto ct = from_hex(push_chunked(int8 | camellia(key, mode) / int8, pt, 5));
            EXPECT_EQ(push_chunked(camellia(key, mode) | int8, ct, 7), to_hex(pt)) << static_cast<int>(mode.cmt);
        }
        auto gct = from_hex(push_chunked(int8 | camellia(key, gcm(iv, pt)) / int8, pt, 9));
        EXPECT_EQ(gct.size(), pt.size() + 16);
        EXPECT_EQ(push_chunked(camellia(key, gcm(iv, pt)) | int8, gct, 4), to_hex(pt));
        // GCM encrypts with CTR from IV || 00000002 (a 12-byte IV)
        auto iv12 = from_hex("000102030405060708090a0b");
        auto ctr_block = from_hex("000102030405060708090a0b00000002");
        EXPECT_EQ(push_chunked(int8 | camellia(key, gcm(iv12)) / int8, pt, 53).substr(0, pt.size() * 2),
            push_chunked(int8 | camellia(key, ctr(ctr_block)) / int8, pt, 53));
    }

    EXPECT_THROW_PREFIX((void)push_chunked(int8 | camellia(from_hex("0102"), ecb()) / int8, from_hex("00"), 1), "camellia: wrong key size");
}


// ARIA: RFC 5794 Appendix A (128, 192, 256-bit keys), RFC 8269 ARIA-CTR and ARIA-GCM
void aria_test()
{
    struct ecb_vector { std::string_view key, pt, ct; };
    const ecb_vector ecb_vectors[] = {
        { "000102030405060708090a0b0c0d0e0f", "00112233445566778899aabbccddeeff", "d718fbd6ab644c739da95f3be6451778" },
        { "000102030405060708090a0b0c0d0e0f1011121314151617", "00112233445566778899aabbccddeeff", "26449c1805dbe7aa25a468ce263a9e79" },
        { "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "00112233445566778899aabbccddeeff", "f92bd7c79fb72e2f2b8f80c1972d24fc" },
    };
    for (auto const& v : ecb_vectors) {
        SCOPED_TRACE(v.key);
        auto key = from_hex(v.key);
        DATAFORGE_TEST(base16l | int8 | aria(key, ecb(padding_type::none)) / int8 | base16l, v.pt, v.ct);
        DATAFORGE_TEST(base16l | int8 / aria(key, ecb(padding_type::none)) | int8 | base16l, v.ct, v.pt);
    }

    // RFC 8269 A.1: ARIA-CTR (SRTP), the IV is the whole initial counter block
    {
        auto iv = from_hex("cd3a7c42e69915ed7a2a263985640000");
        auto pt = "f57af5fd4ae19562976ec57a5a7ad55a5af5c5e5c5fdf5c55ad57a4a7272d57262e9729566ed66e97ac54a4a5a7ad5e1"
                  "5ae5fdd5fd5ac5d56ae56ad5c572d54ae54ac55a956afd6aed5a4ac562957a9516991691d572fd14e97ae962ed7a9f4a"
                  "955af572e162f57a956666e17ae1f54a95f566d54a66e16e4afd6a9f7ae1c5c55ae5d56afde916c5e94a6ec56695e14a"
                  "fde1148416e94ad57ac5146ed59d1cc5"sv;
        const std::string_view ctr_vectors[][2] = {
            { "0c5ffd37a11edc42c325287fc0604f2e",
              "1bf753f412e6f35058cc398dc851aae3a6ccdcb463fbed9cfb3de2fb76fdffa9e481f5efb64c92487f59dabbc7cc72da"
              "092485f3fbad87888820b86037311fa44330e18a59a1e1338ba2c21458493a57463475c54691f91cec785429119e0dfc"
              "d9048f90e07fecd50b528e8c62ee6e71445de5d7f659405135aff3604c2ca4ff4aaca40809cb9eee42cc4ad232307570"
              "81ca289f2851d3315e9568b501fdce6d" },
            { "0c5ffd37a11edc42c325287fc0604f2e3e8cd5671a00fe3216aa5eb105783b54",
              "c424c59fd5696305e5b13d8e8ca7656617ccd7471088af9debf07b55c750f804a5ac2b737be48140958a9b420524112a"
              "e72e4da5bca59d2b1019ddd7dbdc30b43d5f046152ced40947d62d2c93e7b8e50f02db2b6b61b010e4c1566884de1fa9"
              "702cdf8157e8aedfe3dd77c76bb50c25ae4d624615c15acfdeeb5f79482aaa01d3e4c05eb601eca2bd10518e9d46b021"
              "16359232e9eac0fabd05235dd09e6dea" },
        };
        for (auto const& v : ctr_vectors) {
            SCOPED_TRACE(v[0]);
            auto key = from_hex(v[0]);
            DATAFORGE_TEST(base16l | int8 | aria(key, ctr(iv)) / int8 | base16l, pt, v[1]);
            DATAFORGE_TEST(base16l | int8 / aria(key, ctr(iv)) | int8 | base16l, v[1], pt);
        }
    }

    // RFC 8269 A.2: ARIA-GCM (SRTP AEAD), the RTP header is the associated data
    {
        auto iv = from_hex("000020e8f5eb00000000315e");
        auto aad = from_hex("8008315ebf2e6fe020e8f5eb");
        auto pt = "f57af5fd4ae19562976ec57a5a7ad55a5af5c5e5c5fdf5c55ad57a4a7272d57262e9729566ed66e97ac54a4a5a7ad5e1"
                  "5ae5fdd5fd5ac5d56ae56ad5c572d54ae54ac55a956afd6aed5a4ac562957a9516991691d572fd14e97ae962ed7a9f4a"
                  "955af572e162f57a956666e17ae1f54a95f566d54a66e16e4afd6a9f7ae1c5c55ae5d56afde916c5e94a6ec56695e14a"
                  "fde1148416e94ad57ac5146ed59d1cc5"sv;
        const std::string_view gcm_vectors[][2] = {
            { "e91e5e75da65554a48181f3846349562",
              "4d8a9a0675550c704b17d8c9ddc81a5cd6f7da34f2fe1b3db7cb3dfb9697102ea0f3c1fc2dbc873d44bceeae8e444297"
              "4ba21ff6789d3272613fb9631a7cf3f14bacbeb421633a90ffbe58c2fa6bdca534f10d0de0502ce1d531b6336e588782"
              "78531e5c22bc6c85bbd784d78d9e680aa19031aaf89101d669d7a3965c1f7e16229d7463e0535f4e253f5d18187d40b8"
              "ae0f564bd970b5e7e2adfb211e89a9535abace3f37f5a736f4be984bbffbedc1" },
            { "0c5ffd37a11edc42c325287fc0604f2e3e8cd5671a00fe3216aa5eb105783b54",
              "6f9e4bcbc8c85fc0128fb1e4a0a20cb9932ff74581f54fc013dd054b19f99371425b352d97d3f337b90b63d1b082adee"
              "ea9d2d7391897d591b985e55fb50cb5350cf7d38dc27dda127c078a149c8eb98083d66363a46e3726af217d3a00275ad"
              "5bf772c7610ea4c23006878f0ee69a8397703169a419303f40b72e4573714d19e2697df61e7c7252e5abc6bade876ac4"
              "961bfac4d5e867afca351a48aed52822e210d6ced2cf430ff841472915e7ef48" },
        };
        for (auto const& v : gcm_vectors) {
            SCOPED_TRACE(v[0]);
            auto key = from_hex(v[0]);
            DATAFORGE_TEST(base16l | int8 | aria(key, gcm(iv, aad)) / int8 | base16l, pt, v[1]);
            DATAFORGE_TEST(base16l | int8 / aria(key, gcm(iv, aad)) | int8 | base16l, v[1], pt);
            auto bad = from_hex(v[1]);
            bad[3] ^= 0x10;
            CONV_PUSH_EXCEPTION_TEST(aria(key, gcm(iv, aad)) | int8, bad, "authentication failed");
        }
    }

    // round trips through the other modes and GCM
    for (auto const& v : ecb_vectors) {
        auto key = from_hex(v.key);
        auto iv = from_hex("000102030405060708090a0b0c0d0e0f");
        std::vector<unsigned char> pt(53);
        for (size_t i = 0; i < pt.size(); ++i) pt[i] = static_cast<unsigned char>(i * 29 + 3);
        for (auto mode : { cbc(iv, padding_type::pkcs), cbc(iv, padding_type::none), ecb(padding_type::none), pcbc(iv, padding_type::pkcs), cfb(iv), ofb(iv) }) {
            auto ct = from_hex(push_chunked(int8 | aria(key, mode) / int8, pt, 5));
            EXPECT_EQ(push_chunked(aria(key, mode) | int8, ct, 7), to_hex(pt)) << static_cast<int>(mode.cmt);
        }
        auto gct = from_hex(push_chunked(int8 | aria(key, gcm(iv, pt)) / int8, pt, 9));
        EXPECT_EQ(gct.size(), pt.size() + 16);
        EXPECT_EQ(push_chunked(aria(key, gcm(iv, pt)) | int8, gct, 4), to_hex(pt));
    }

    EXPECT_THROW_PREFIX((void)push_chunked(int8 | aria(from_hex("0102"), ecb()) / int8, from_hex("00"), 1), "aria: wrong key size");
}


// SEED: RFC 4269 Appendix B and the RFC 4196 SEED-CBC vectors
void seed_test()
{
    struct ecb_vector { std::string_view key, pt, ct; };
    const ecb_vector ecb_vectors[] = {
        { "00000000000000000000000000000000", "000102030405060708090a0b0c0d0e0f", "5ebac6e0054e166819aff1cc6d346cdb" },
        { "000102030405060708090a0b0c0d0e0f", "00000000000000000000000000000000", "c11f22f20140505084483597e4370f43" },
        { "4706480851e61be85d74bfb3fd956185", "83a2f8a288641fb9a4e9a5cc2f131c7d", "ee54d13ebcae706d226bc3142cd40d4a" },
        { "28dbc3bc49ffd87dcfa509b11d422be7", "b41e6be2eba84a148e2eed84593c5ec7", "9b9b7bfcd1813cb95d0b3618f40f5122" },
    };
    for (auto const& v : ecb_vectors) {
        SCOPED_TRACE(v.key);
        auto key = from_hex(v.key);
        DATAFORGE_TEST(base16l | int8 | seed(key, ecb(padding_type::none)) / int8 | base16l, v.pt, v.ct);
        DATAFORGE_TEST(base16l | int8 / seed(key, ecb(padding_type::none)) | int8 | base16l, v.ct, v.pt);
    }

    struct cbc_vector { std::string_view key, iv, pt, ct; };
    const cbc_vector cbc_vectors[] = {
        { "ed2401ad22fa255991bafdb01fefd697", "93eb149f92c9905bae5cd34da06c3c8e",
          "b40d7003d9b6904b35622750c91a24575bb9a632364aa26e3ac0cf3a9c9d0dcb",
          "f072c5b1a0588c105af8301adcd91dd067f6822155304bf3aad75ceb44341c25" },
        { "88e34f8f081779f1e9f394370ad40589", "268d66a735a81a816fbad9fa36162501",
          "d76d0d18327ec562b15e6bc365ac0c0f8d41e0bb938568aeebfd92ed1affa096394d20fc5277ddfc4de8b0fce1eb2b93"
          "d4ae40ef4768c613b50b8942f7d4b9b3",
          "a293eae9d9aebfac37ba714bd774e427e8b706d7e7d9a097228639e0b62b3b34ced11609cef2abaaec2edf979308f379"
          "c31527a8267783e5cba3538982b48d06" },
    };
    for (auto const& v : cbc_vectors) {
        SCOPED_TRACE(v.key);
        auto key = from_hex(v.key);
        auto iv = from_hex(v.iv); // the mode keeps a span: the IV must outlive it
        auto mode = cbc(iv, padding_type::none);
        DATAFORGE_TEST(base16l | int8 | seed(key, mode) / int8 | base16l, v.pt, v.ct);
        DATAFORGE_TEST(base16l | int8 / seed(key, mode) | int8 | base16l, v.ct, v.pt);
    }

    // round trips through the other modes and GCM
    for (auto const& v : ecb_vectors) {
        auto key = from_hex(v.key);
        auto iv = from_hex("000102030405060708090a0b0c0d0e0f");
        std::vector<unsigned char> pt(53);
        for (size_t i = 0; i < pt.size(); ++i) pt[i] = static_cast<unsigned char>(i * 37 + 11);
        for (auto mode : { cbc(iv, padding_type::pkcs), ecb(padding_type::none), pcbc(iv, padding_type::pkcs), ctr(iv), cfb(iv), ofb(iv) }) {
            auto ct = from_hex(push_chunked(int8 | seed(key, mode) / int8, pt, 5));
            EXPECT_EQ(push_chunked(seed(key, mode) | int8, ct, 7), to_hex(pt)) << static_cast<int>(mode.cmt);
        }
        auto gct = from_hex(push_chunked(int8 | seed(key, gcm(iv, pt)) / int8, pt, 9));
        EXPECT_EQ(gct.size(), pt.size() + 16);
        EXPECT_EQ(push_chunked(seed(key, gcm(iv, pt)) | int8, gct, 4), to_hex(pt));
        gct[0] ^= 1;
        CONV_PUSH_EXCEPTION_TEST(seed(key, gcm(iv, pt)) | int8, gct, "authentication failed");
    }

    EXPECT_THROW_PREFIX((void)push_chunked(int8 | seed(from_hex("000102030405060708090a0b0c0d0e0f1011121314151617"), ecb()) / int8, from_hex("00"), 1), "seed: wrong key size");
}


// Twofish: a sample of the vectors of the Twofish paper (as in Botan), the Linux kernel ECB, CBC and
// CTR vectors
void twofish_test()
{
    // a sample of the Botan Twofish vectors (the Twofish paper tables: ecb_tbl, ecb_vk, ecb_vt)
    const std::string_view ecb_vectors[][3] = {
        { "00000000000000000000000000000000", "000000000000000000000000000000009f589f5cf6122c32b6bfec2f2ae8c35a", "9f589f5cf6122c32b6bfec2f2ae8c35ad491db16e7b1c39e86cb086b789f5419" },
        { "be422651c56f2622da0201815a95a820", "113b19f2d778473990480cee4da238d1", "e6942e9a86e544cf3e3364f20be011df" },
        { "deddac6029b01574d9babb099dc6ca6c", "5ea82eea2244ded42cca2f835d5615df", "1e3853f7ffa57091771dd8cdee9414de" },
        { "b23e8c2c731c514017d1f2b88d77d2089594cf62d48acd34", "93cc592bc96d95fa8ac32da894f6ab89", "26516e6bd4aef86af4f4ad58fa41a14c" },
        { "3c7ddc5fe6e5888fe61deda0c69cd320aab346d9123a8140", "34aa645c7e3532098ada91bb128ed821", "7a5d12e315038522da01ec0834b1322c" },
        { "6cb4561c40bf0a9705931cb6d408e7fa90afe91bb288544f2c32dc239b2635e6", "3059d6d61753b958d92f4781c8640e58", "e69465770505d7f80ef68ca38ab3a3d6" },
        { "3b491f930230a0170819cacb48f9030c65527b29d489c8cddc62e5e7ffc4e924", "a7c8193f35af63b51d7f9dedcec85866", "009a48f9a1c27f9aa5f9bd909c848b60" },
        { "a443ea1b2c5747ce7ec5f21d4fe0c1475cfa5bd213a74f02e65390a4c14a1df6", "d2ded73e59319a8138e0331f0ea149ea", "2e2158bc3e5fc714c1eeeca0ea696d48" },
        { "00008000000000000000000000000000", "00000000000000000000000000000000", "fd49069ae9f1874a264a7bfd894ed886" },
        { "00000000080000000000000000000000", "00000000000000000000000000000000", "58ab1112e0598586e07fc8359ddfc7ec" },
        { "00000000000000800000000000000000", "00000000000000000000000000000000", "e2799d5c380b49d2f6997009079d03d3" },
        { "00000000000000000008000000000000", "00000000000000000000000000000000", "148ed6e8fec02168377c96956ae18d93" },
        { "00000000000000000000000080000000", "00000000000000000000000000000000", "d80d1378e30036d92b4a359f68d0cbfe" },
        { "00000000000000000000000000000800", "00000000000000000000000000000000", "9d730e0f7450183c0804d6817cbe058e" },
        { "008000000000000000000000000000000000000000000000", "00000000000000000000000000000000", "efef0047892a043a1d594118477ca513" },
        { "000000080000000000000000000000000000000000000000", "00000000000000000000000000000000", "f01fb3fa3e84dea6057f3d88cd651876" },
        { "000000000000800000000000000000000000000000000000", "00000000000000000000000000000000", "09d32779d0c8d02e0670f377187756fc" },
        { "000000000000000008000000000000000000000000000000", "00000000000000000000000000000000", "435088dbdd8646a7fca8851ca2fa1fb5" },
        { "000000000000000000000080000000000000000000000000", "00000000000000000000000000000000", "b1ecc134eb7221ce00ebb977e08020e2" },
        { "000000000000000000000000000800000000000000000000", "00000000000000000000000000000000", "e6c0bee988e017e708ff1a1dcfe38fc8" },
        { "000000000000000000000000000000008000000000000000", "00000000000000000000000000000000", "aa525000b28a88169212096b6d5ff58d" },
        { "000000000000000000000000000000000000080000000000", "00000000000000000000000000000000", "c9b8fbfbf1a120bf47d0f2f48dd23661" },
        { "000000000000000000000000000000000000000000800000", "00000000000000000000000000000000", "2bcfad82613ffd8d9bcbc539c1158bc9" },
        { "000000000000000000000000000000000000000000000008", "00000000000000000000000000000000", "925721e954372c9ea115bff97bbe9a12" },
        { "0000800000000000000000000000000000000000000000000000000000000000", "00000000000000000000000000000000", "5ae3aba331c5d765e3d112b1da09e7bc" },
        { "0000000008000000000000000000000000000000000000000000000000000000", "00000000000000000000000000000000", "a93d98c055ddaa592390cadb0f0c468d" },
        { "0000000000000080000000000000000000000000000000000000000000000000", "00000000000000000000000000000000", "49c27499eec1989626b1e50435ba0273" },
        { "0000000000000000000800000000000000000000000000000000000000000000", "00000000000000000000000000000000", "03666f848f252b501754773cb68cf3b2" },
        { "0000000000000000000000008000000000000000000000000000000000000000", "00000000000000000000000000000000", "0a44fdeaa17e5f3e536a08d7a5b3267b" },
        { "0000000000000000000000000000080000000000000000000000000000000000", "00000000000000000000000000000000", "704414e13dcad9df7f593f630e68e13c" },
        { "0000000000000000000000000000000000800000000000000000000000000000", "00000000000000000000000000000000", "545690c09c8c396f1273510da9065c12" },
        { "0000000000000000000000000000000000000008000000000000000000000000", "00000000000000000000000000000000", "994fdcc09c25400d14c05117b936eecd" },
        { "0000000000000000000000000000000000000000000080000000000000000000", "00000000000000000000000000000000", "eb4bba7f94ce9429255a583d2f9810cd" },
        { "0000000000000000000000000000000000000000000000000800000000000000", "00000000000000000000000000000000", "681654df6668cddf1d3d604483ab483b" },
        { "0000000000000000000000000000000000000000000000000000008000000000", "00000000000000000000000000000000", "684085d0be8ae0d617b2efef62caac93" },
        { "0000000000000000000000000000000000000000000000000000000000080000", "00000000000000000000000000000000", "deb5ac8f895aff45ba5815d4912d8371" },
        { "000000000000000000000000000000000000000000000000", "00000000000000000000000000000000efa71f788965bd4453f860178fc19101", "efa71f788965bd4453f860178fc1910188b2b2706b105e36b446bb6d731a1e88" },
        { "0000000000000000000000000000000000000000000000000000000000000000", "0000000000000000000000000000000057ff739d4dc92c1bd7fc01700cc8216f", "57ff739d4dc92c1bd7fc01700cc8216fd43bb7556ea32e46f2a282b7d45b4e0d" },
        { "0000000000000000000000000000000000000000000000000000000000000001", "00000000000000000000000000000000", "85f345366155d13f8f257734d2cbd6d9" },
    };
    for (auto const& v : ecb_vectors) {
        SCOPED_TRACE(v[0]);
        auto key = from_hex(v[0]);
        DATAFORGE_TEST(base16l | int8 | twofish(key, ecb(padding_type::none)) / int8 | base16l, v[1], v[2]);
        DATAFORGE_TEST(base16l | int8 / twofish(key, ecb(padding_type::none)) | int8 | base16l, v[2], v[1]);
    }

    // Linux crypto/testmgr.h tf_tv_template (ECB)
    {
        const std::string_view kecb[][4] = {
            { "00000000000000000000000000000000", "",
              "00000000000000000000000000000000",
              "9f589f5cf6122c32b6bfec2f2ae8c35a" },
            { "0123456789abcdeffedcba98765432100011223344556677", "",
              "00000000000000000000000000000000",
              "cfd1d2e5a9be9cdf501f13b892bd2248" },
            { "0123456789abcdeffedcba987654321000112233445566778899aabbccddeeff", "",
              "00000000000000000000000000000000",
              "37527be0052334b89f0cfccae87cfa20" },
            { "3f85623f1cf9d61cf9d6b3906d4a906d4a2704e12704e1be9b78be9b7855320f", "",
              "56ed841b8f26bd31c85ff66a01980ca33ad145dc730a7e15ac20b74ee559f0871e9229c034cb62f96d049b0fa63dd448"
              "df760d8118af23ba51e85cf38a21952cc337ce65fc70079e12a940d74be27910841bb226bd54eb5ff68d01982fc63ad1"
              "68ff730aa115ac43da4ee57c13871eb529c057ee62f990049b32c93dd46b02760da418af46dd51e87f168a21b82cc35a"
              "f165fc93079e35cc40d76e057910a71bb249e054eb82198d24bb2fc65df468ff960aa138cf43da71087c13aa1eb54ce3"
              "57ee851c9027be32c960f76b02990da43bd246dd740b7f16ad21b84fe65af1881f932ac135cc63fa6e059c10a73ed549"
              "e0770e8219b024bb52e95df48b22962dc438cf66fd71089f13aa41d84ce37a11851cb327be55ec60f78e029930c73bd2"
              "6900740ba216ad44db4fe67d14881fb62ac158ef63fa91059c33ca3ed56c03770ea519b047de52e980178b22b92dc45b"
              "f266fd94089f36cd41d86f067a11a81cb34ae155ec831a8e25bc30c75ef56900970ba239d044db72097d14ab1fb64de4"
              "58ef861d9128bf33ca61f86c039a0ea53cd347de750c8017ae22b950e75bf28920942bc236cd64fb6f069d11a83fd64a"
              "e1780f831ab125bc53ea5ef58c00972ec539d067fe7209a014ab42d94de47b12861db428bf56ed61f88f039a31c83cd3"
              "6a01750ca317ae45dc50e77e158920b7",
              "88cb1ec2af8a97fff690469c4a0f08dcdeabadfafca8c23de0e48b3fd5a3f714349eb608b2dda8f5dffac7e809507608"
              "a2b66a59c02b6d0589f682f0d3db0602b5115c5e791aac435cc0304b6b16a140802788ba2c7442e01ba58508b9e6227a"
              "363b0d9fa0226c2a917547bc67214ef9eaffd9d5c0fc9e2c3eadc6610e937a2209c88dc18eb48b5cc62442b8236680a9"
              "320b7a29bfb30b63432713a9beebbdf3336270e21b867aa1514a16fe29637ed07aa46e2cf8c1dbe8cb4dd28c0414b466"
              "41b73a96167c1d5bb641426443ee6e7c8baf019ca46e758fde109fa6e7d6449766a3960f1c2560f53c2e32690e82ff27"
              "0fb506dad831156cdf186c87f53b119a1b421f5b29199613682e5e081c8f324b81776df4a00142ecdd5bfd3a8e6a14fb"
              "8354df0f86b7ea404639f72a898d4e965f5f6d76c6139d3d1d5f0c7de2bcc21616be893eb061a25dafd1405f1ab82641"
              "c6bd36efed29506d10ef26e8a893113f2d1f88207745f56608b9f1efb193a88165c5cd3e8c06602cb2107aca052559db"
              "c728f52035529e62f888241c4d84123939e42ef4d49d2bbc8766e6c06b319a6603dc95d86bd0308fdf8f8dfaec1f08bd"
              "a363e2714f03948750df151fed3aa37f1f2ab5a169ac4b0d849b2ae955dd46911533f32b9b469700f029d8595d3337f9"
              "58339b78c758486b2c7564c4cac17ed5" },
        };
        for (auto const& v : kecb) {
            SCOPED_TRACE(v[0]);
            auto key = from_hex(v[0]);
            auto iv = from_hex(v[1]);
            DATAFORGE_TEST(base16l | int8 | twofish(key, ecb(padding_type::none)) / int8 | base16l, v[2], v[3]);
            DATAFORGE_TEST(base16l | int8 / twofish(key, ecb(padding_type::none)) | int8 | base16l, v[3], v[2]);
        }
    }

    // Linux crypto/testmgr.h tf_cbc_tv_template (CBC)
    {
        const std::string_view kcbc[][4] = {
            { "00000000000000000000000000000000", "00000000000000000000000000000000",
              "00000000000000000000000000000000",
              "9f589f5cf6122c32b6bfec2f2ae8c35a" },
            { "00000000000000000000000000000000", "9f589f5cf6122c32b6bfec2f2ae8c35a",
              "00000000000000000000000000000000",
              "d491db16e7b1c39e86cb086b789f5419" },
            { "00000000000000000000000000000000", "d491db16e7b1c39e86cb086b789f5419",
              "00000000000000000000000000000000",
              "05ef8c61a811582634ba5cb7106aa641" },
            { "00000000000000000000000000000000", "00000000000000000000000000000000",
              "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
              "9f589f5cf6122c32b6bfec2f2ae8c35ad491db16e7b1c39e86cb086b789f541905ef8c61a811582634ba5cb7106aa641" },
            { "85623f1cf9d61cf9d6b3906d4a906d4a2704e12704e1be9b78be9b7855320f55", "e22489ee53b81d5fc4298ef3359aff64",
              "56ed841b8f26bd31c85ff66a01980ca33ad145dc730a7e15ac20b74ee559f0871e9229c034cb62f96d049b0fa63dd448"
              "df760d8118af23ba51e85cf38a21952cc337ce65fc70079e12a940d74be27910841bb226bd54eb5ff68d01982fc63ad1"
              "68ff730aa115ac43da4ee57c13871eb529c057ee62f990049b32c93dd46b02760da418af46dd51e87f168a21b82cc35a"
              "f165fc93079e35cc40d76e057910a71bb249e054eb82198d24bb2fc65df468ff960aa138cf43da71087c13aa1eb54ce3"
              "57ee851c9027be32c960f76b02990da43bd246dd740b7f16ad21b84fe65af1881f932ac135cc63fa6e059c10a73ed549"
              "e0770e8219b024bb52e95df48b22962dc438cf66fd71089f13aa41d84ce37a11851cb327be55ec60f78e029930c73bd2"
              "6900740ba216ad44db4fe67d14881fb62ac158ef63fa91059c33ca3ed56c03770ea519b047de52e980178b22b92dc45b"
              "f266fd94089f36cd41d86f067a11a81cb34ae155ec831a8e25bc30c75ef56900970ba239d044db72097d14ab1fb64de4"
              "58ef861d9128bf33ca61f86c039a0ea53cd347de750c8017ae22b950e75bf28920942bc236cd64fb6f069d11a83fd64a"
              "e1780f831ab125bc53ea5ef58c00972ec539d067fe7209a014ab42d94de47b12861db428bf56ed61f88f039a31c83cd3"
              "6a01750ca317ae45dc50e77e158920b7",
              "c8fff253a62709d13338c2c00c147eb5261b050c05123fc0f91c022840966fd03d32dfda56006eee5b2a729dc24d19bc"
              "8c53fa876fdd81a3b1d34465dfe763384afcdcec3f268eb843fcfe18b5116d31818b0d75f680ec8404b9e60963ed39db"
              "c3f614d66e5e8bbd3efad798506fd96302cd0d394b0dec80e36a17f4ccadff6845ddc8831d41960d912e05d35982e043"
              "904fb9f7ad6b2eafa7840053cd6fd10c4ef95a23fbcac7d3a9aa9db23f66f1ac25218ff7eff26adfe8da751a8af1dd38"
              "1ff93d684abb9e341f661f9c2b54ff607f294b55808f4ea7a69a0ad90d1900f81fbc0c406bec99259470740e1dc5bc12"
              "f342be95bffb4e559ab9ce14165bdcd375426204311f957c661a97dc2f405c3978e602db49e1c647c2789abbf3becb93"
              "d8b8e8bb8cb39ba7c289f39188833df029a2cdb57916c24011038e9cfdc943c4c219f04a32ef0c2bd32be9d44cde95cf"
              "0403d32c7f82c8fa0fd87a397b01419c78b6c9bff9785788b1a5e1e0d916d4c8eec4be7b555900481bbc14fa2a9dc91c"
              "fb283f95ddb7d6ce3a7f090c0e69307dbc689c912a595704ed1a1e00b1859204288c0c3cc1d512f74c3eb0e786626891"
              "fcc4e2cea6dc5e935d8d8c68b3b2b96416b8c86fd8ee21bdac180c7d0d05abf1fadde248df4c023969a162bd493a9d91"
              "307056a437dd7cc00aa330102625412c" },
        };
        for (auto const& v : kcbc) {
            SCOPED_TRACE(v[0]);
            auto key = from_hex(v[0]);
            auto iv = from_hex(v[1]);
            DATAFORGE_TEST(base16l | int8 | twofish(key, cbc(iv, padding_type::none)) / int8 | base16l, v[2], v[3]);
            DATAFORGE_TEST(base16l | int8 / twofish(key, cbc(iv, padding_type::none)) | int8 | base16l, v[3], v[2]);
        }
    }

    // Linux crypto/testmgr.h tf_ctr_tv_template (CTR, a 128-bit big-endian counter; one starts at ff..ff and wraps)
    {
        const std::string_view kctr[][4] = {
            { "85623f1cf9d61cf9d6b3906d4a906d4a2704e12704e1be9b78be9b7855320f55", "e22489ee53b81d5fc4298ef3359aff64",
              "56ed841b8f26bd31c85ff66a01980ca33ad145dc730a7e15ac20b74ee559f0871e9229c034cb62f96d049b0fa63dd448"
              "df760d8118af23ba51e85cf38a21952cc337ce65fc70079e12a940d74be27910841bb226bd54eb5ff68d01982fc63ad1"
              "68ff730aa115ac43da4ee57c13871eb529c057ee62f990049b32c93dd46b02760da418af46dd51e87f168a21b82cc35a"
              "f165fc93079e35cc40d76e057910a71bb249e054eb82198d24bb2fc65df468ff960aa138cf43da71087c13aa1eb54ce3"
              "57ee851c9027be32c960f76b02990da43bd246dd740b7f16ad21b84fe65af1881f932ac135cc63fa6e059c10a73ed549"
              "e0770e8219b024bb52e95df48b22962dc438cf66fd71089f13aa41d84ce37a11851cb327be55ec60f78e029930c73bd2"
              "6900740ba216ad44db4fe67d14881fb62ac158ef63fa91059c33ca3ed56c03770ea519b047de52e980178b22b92dc45b"
              "f266fd94089f36cd41d86f067a11a81cb34ae155ec831a8e25bc30c75ef56900970ba239d044db72097d14ab1fb64de4"
              "58ef861d9128bf33ca61f86c039a0ea53cd347de750c8017ae22b950e75bf28920942bc236cd64fb6f069d11a83fd64a"
              "e1780f831ab125bc53ea5ef58c00972ec539d067fe7209a014ab42d94de47b12861db428bf56ed61f88f039a31c83cd3"
              "6a01750ca317ae45dc50e77e158920b7",
              "dfdd69fab02efdfe709ec54bc9d4a130269b89a1ee43e05255174ec70e331ff19f8d409f24fd92a0bc8f35dd6738d8aa"
              "cff848cafbe45c600141211238ab524fa85720e0216a170d0ef98e4942003c9414c0d08d8a98eb29ecae9644c03c48dc"
              "2935252fe7116c68c8670a2ff407bef92c318740abb2b6fad2c96d5c50e9e67ee30ad2d56d8d649e70ce0376dde0f08c"
              "84868b6afec7f9692efefcc2c41a5558b3bee27eed39426cb442979aece10a0602c5039dc4481566356ac2c9a22630bb"
              "db2dc8082ba0291a236148ea800427aa6949e8e84a836b5aca7cd3b1b50bcc23741fa987cdedc02dbfebcf162d2a2e1d"
              "96ba36114541dacea448808b06f498898b230853f4d45a248bf84373d1eec4b0f8fe090c7505380b7c81de9de4613763"
              "63ad12d204b9ce455a1a6eb3782aa47486d0e3ffda389cb5b8b1db382fc56ab4eb6e96e84380b551612d48aa0765118c"
              "48e3907e783aec97053d84e7902baabd83290e1a81737be07a014a373b777f8d49a42f6ebe68990899aa4c1204ae1f77"
              "3588f165060a0b4d47f950385d71f96edeec61352c4c9650e828939c7e01c604b2d6bc6c17ebc17d11e9438376aa5337"
              "0c1d39895372097ed9851604a52c056f170c6e66aa84a7d9e2d9c4eb433eb18d7c36c771709c10d8e8472a4dfda1bce3"
              "b932e2c182acfeccc5c97f9ecf337adf" },
            { "85623f1cf9d61cf9d6b3906d4a906d4a2704e12704e1be9b78be9b7855320f55", "fffffffffffffffffffffffffffffffd",
              "56ed841b8f26bd31c85ff66a01980ca33ad145dc730a7e15ac20b74ee559f0871e9229c034cb62f96d049b0fa63dd448"
              "df760d8118af23ba51e85cf38a21952cc337ce65fc70079e12a940d74be27910841bb226bd54eb5ff68d01982fc63ad1"
              "68ff730aa115ac43da4ee57c13871eb529c057ee62f990049b32c93dd46b02760da418af46dd51e87f168a21b82cc35a"
              "f165fc93079e35cc40d76e057910a71bb249e054eb82198d24bb2fc65df468ff960aa138cf43da71087c13aa1eb54ce3"
              "57ee851c9027be32c960f76b02990da43bd246dd740b7f16ad21b84fe65af1881f932ac135cc63fa6e059c10a73ed549"
              "e0770e8219b024bb52e95df48b22962dc438cf66fd71089f13aa41d84ce37a11851cb327be55ec60f78e029930c73bd2"
              "6900740ba216ad44db4fe67d14881fb62ac158ef63fa91059c33ca3ed56c03770ea519b047de52e980178b22b92dc45b"
              "f266fd94089f36cd41d86f067a11a81cb34ae155ec831a8e25bc30c75ef56900970ba239d044db72097d14ab1fb64de4"
              "58ef861d9128bf33ca61f86c039a0ea53cd347de750c8017ae22b950e75bf28920942bc236cd64fb6f069d11a83fd64a"
              "e1780f831ab125bc53ea5ef58c00972ec539d067fe7209a014ab42d94de47b12861db428bf56ed61f88f039a31c83cd3"
              "6a01750ca317ae45dc50e77e158920b7",
              "eb44af4927b8fb444ca6c30c8bd0010c53c81638de404f91256d4ca09a871eda887e89e9672b83a25f2e233e45b9777b"
              "a67e4736819f9bf3e0f0d747a9c8ef330c43fe67500a2c3ea0e1258e80074ac064899f6a279607a69bc81b2160ae5d01"
              "e2cdc8aa6c9d1c34391809a4825978e7fc5965f294fffbe23cdab19095bf91e3e687319e1685adb14cae434d1958b55e"
              "2ef509aa39f4c0b3d44ddb737ad4f1bf89164d2da226337218337ed6d216a454f48cb352df219cebbf49d3f90506cbd2"
              "a9d23b6e198cbc19ab89d6d8cd56895eac00e350634a809a05bc5039d332d90de3200d7554ece63114b93a590043378e"
              "8c5a796214768aae8fcca16c3878dd2d8b6deabd7b25ff60c987b1791ea5866881b4e2c1057d3a73d0da75779e0527f1"
              "08a966646cbc82172c235f624d021a58e7b7236de220daefb4b33fb22b6998839587135760d7b5b1ee0a2f95364c765d"
              "5fd919edb9a548bfc8ab0f71cc618e0ad02944a8b9c1e8c8c9a82881fb50f2f026ae39b891cda8acde551b5014534417"
              "5446fcb1e4076b9a0114f02e2edb461b1a0997a9b6977906fbcb85cfdda141b100aaf7e08973fbe5bf84dbc9cdc4a20d"
              "3bacf9df96bf88234167a124997ecc9b028f6a49f625ba7af478fd7962634f14d6111104055f7eea4cb6f8f45f485254"
              "9463a84ecfd21b1b22186aaf6e3ee10d" },
            { "85623f1cf9d61cf9d6b3906d4a906d4a2704e12704e1be9b78be9b7855320f55", "e22489ee53b81d5fc4298ef3359aff64",
              "56ed841b8f26bd31c85ff66a01980ca33ad145dc730a7e15ac20b74ee559f0871e9229c034cb62f96d049b0fa63dd448"
              "df760d8118af23ba51e85cf38a21952cc337ce65fc70079e12a940d74be27910841bb226bd54eb5ff68d01982fc63ad1"
              "68ff730aa115ac43da4ee57c13871eb529c057ee62f990049b32c93dd46b02760da418af46dd51e87f168a21b82cc35a"
              "f165fc93079e35cc40d76e057910a71bb249e054eb82198d24bb2fc65df468ff960aa138cf43da71087c13aa1eb54ce3"
              "57ee851c9027be32c960f76b02990da43bd246dd740b7f16ad21b84fe65af1881f932ac135cc63fa6e059c10a73ed549"
              "e0770e8219b024bb52e95df48b22962dc438cf66fd71089f13aa41d84ce37a11851cb327be55ec60f78e029930c73bd2"
              "6900740ba216ad44db4fe67d14881fb62ac158ef63fa91059c33ca3ed56c03770ea519b047de52e980178b22b92dc45b"
              "f266fd94089f36cd41d86f067a11a81cb34ae155ec831a8e25bc30c75ef56900970ba239d044db72097d14ab1fb64de4"
              "58ef861d9128bf33ca61f86c039a0ea53cd347de750c8017ae22b950e75bf28920942bc236cd64fb6f069d11a83fd64a"
              "e1780f831ab125bc53ea5ef58c00972ec539d067fe7209a014ab42d94de47b12861db428bf56ed61f88f039a31c83cd3"
              "6a01750ca317ae45dc50e77e158920b72bc259",
              "dfdd69fab02efdfe709ec54bc9d4a130269b89a1ee43e05255174ec70e331ff19f8d409f24fd92a0bc8f35dd6738d8aa"
              "cff848cafbe45c600141211238ab524fa85720e0216a170d0ef98e4942003c9414c0d08d8a98eb29ecae9644c03c48dc"
              "2935252fe7116c68c8670a2ff407bef92c318740abb2b6fad2c96d5c50e9e67ee30ad2d56d8d649e70ce0376dde0f08c"
              "84868b6afec7f9692efefcc2c41a5558b3bee27eed39426cb442979aece10a0602c5039dc4481566356ac2c9a22630bb"
              "db2dc8082ba0291a236148ea800427aa6949e8e84a836b5aca7cd3b1b50bcc23741fa987cdedc02dbfebcf162d2a2e1d"
              "96ba36114541dacea448808b06f498898b230853f4d45a248bf84373d1eec4b0f8fe090c7505380b7c81de9de4613763"
              "63ad12d204b9ce455a1a6eb3782aa47486d0e3ffda389cb5b8b1db382fc56ab4eb6e96e84380b551612d48aa0765118c"
              "48e3907e783aec97053d84e7902baabd83290e1a81737be07a014a373b777f8d49a42f6ebe68990899aa4c1204ae1f77"
              "3588f165060a0b4d47f950385d71f96edeec61352c4c9650e828939c7e01c604b2d6bc6c17ebc17d11e9438376aa5337"
              "0c1d39895372097ed9851604a52c056f170c6e66aa84a7d9e2d9c4eb433eb18d7c36c771709c10d8e8472a4dfda1bce3"
              "b932e2c182acfeccc5c97f9ecf337adf6c829d" },
        };
        for (auto const& v : kctr) {
            SCOPED_TRACE(v[0]);
            auto key = from_hex(v[0]);
            auto iv = from_hex(v[1]);
            DATAFORGE_TEST(base16l | int8 | twofish(key, ctr(iv)) / int8 | base16l, v[2], v[3]);
            DATAFORGE_TEST(base16l | int8 / twofish(key, ctr(iv)) | int8 | base16l, v[3], v[2]);
        }
    }

    // a short key is padded with zeros
    {
        auto pt = from_hex("00112233445566778899aabbccddeeff");
        auto k10 = from_hex("0102030405060708090a");
        auto k16 = from_hex("0102030405060708090a000000000000");
        auto k20 = from_hex("0102030405060708090a0b0c0d0e0f1011121314");
        auto k24 = from_hex("0102030405060708090a0b0c0d0e0f101112131400000000");
        EXPECT_EQ(push_chunked(int8 | twofish(k10, ecb(padding_type::none)) / int8, pt, 16), push_chunked(int8 | twofish(k16, ecb(padding_type::none)) / int8, pt, 16));
        EXPECT_EQ(push_chunked(int8 | twofish(k20, ecb(padding_type::none)) / int8, pt, 16), push_chunked(int8 | twofish(k24, ecb(padding_type::none)) / int8, pt, 16));
    }

    // round trips through the other modes and GCM
    for (std::string_view khex : { "000102030405060708090a0b0c0d0e0f"sv, "000102030405060708090a0b0c0d0e0f1011121314151617"sv,
                                   "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"sv }) {
        auto key = from_hex(khex);
        auto iv = from_hex("000102030405060708090a0b0c0d0e0f");
        std::vector<unsigned char> pt(53);
        for (size_t i = 0; i < pt.size(); ++i) pt[i] = static_cast<unsigned char>(i * 41 + 13);
        for (auto mode : { cbc(iv, padding_type::pkcs), ecb(padding_type::none), pcbc(iv, padding_type::pkcs), ctr(iv), cfb(iv), ofb(iv) }) {
            auto ct = from_hex(push_chunked(int8 | twofish(key, mode) / int8, pt, 5));
            EXPECT_EQ(push_chunked(twofish(key, mode) | int8, ct, 7), to_hex(pt)) << static_cast<int>(mode.cmt);
        }
        auto gct = from_hex(push_chunked(int8 | twofish(key, gcm(iv, pt)) / int8, pt, 9));
        EXPECT_EQ(gct.size(), pt.size() + 16);
        EXPECT_EQ(push_chunked(twofish(key, gcm(iv, pt)) | int8, gct, 4), to_hex(pt));
        gct[0] ^= 1;
        CONV_PUSH_EXCEPTION_TEST(twofish(key, gcm(iv, pt)) | int8, gct, "authentication failed");
    }

    EXPECT_THROW_PREFIX((void)push_chunked(int8 | twofish(from_hex(std::string(66, '0')), ecb()) / int8, from_hex("00"), 1), "twofish: wrong key size");
}


// Serpent: a sample of the Botan (NESSIE) vectors, the Linux kernel ECB, CBC and CTR vectors
void serpent_test()
{
    // a sample of the Botan Serpent vectors (the NESSIE byte order)
    const std::string_view ecb_vectors[][3] = {
        { "00000000000000000000000000000080", "00000000000000000000000000000000", "ddd26b98a5ffd82c05345a9dadbfaf49" },
        { "00000000000000000000000040000000", "00000000000000000000000000000000", "03cf30e2ed5c9311f6bf9964c8a7dbb8" },
        { "00000000000000000020000000000000", "00000000000000000000000000000000", "b0fc458f4759641c6fa64fed926c8347" },
        { "00000000000010000000000000000000", "00000000000000000000000000000000", "aee9355b2fbd96a06f8f74dc8882e893" },
        { "00000008000000000000000000000000", "00000000000000000000000000000000", "6ced1c994d0f7b2862715d514840a780" },
        { "04000000000000000000000000000000", "00000000000000000000000000000000", "5e86bb8f6b1175510c6b244281a0b04a" },
        { "00000000000000000000000000000000", "00000000000000000000000000020000", "85fe597694444d1a8d7f1ce219913f4f" },
        { "00000000000000000000000000000000", "00000000000000000000010000000000", "07af806c0b6ecf9dd508c0d108572c37" },
        { "00000000000000000000000000000000", "00000000000080000000000000000000", "c80f1e35ed81ac45835129665ca5c0b5" },
        { "00000000000000000000000000000000", "00000040000000000000000000000000", "a1397ffda7c2a4e9a60e0ab48947b933" },
        { "00000000000000000000000000000000", "20000000000000000000000000000000", "8f773194b78ef2b2740237ef12d08608" },
        { "ffeeddccbbaa99887766554433221100", "145f0b8b663176b95dcab7e9dcd5cc24", "1032547698badcfeefcdab8967452301" },
        { "000000000000000000000000000000000000000000000000", "d29d576fceaba3a7ed9899f2927bd78e", "130e353e1037c22405e8faefb2c3c3e9" },
        { "000000000000000000000000000000000000000000080000", "00000000000000000000000000000000", "b5142cabf118c8ba5da8a201e7e04448" },
        { "000000000000000000000000000000000000040000000000", "00000000000000000000000000000000", "409f6d08c56c0129a485a2cd503aa754" },
        { "000000000000000000000000000000020000000000000000", "00000000000000000000000000000000", "786ec65cc6c717a171822f1dd1ab3ce8" },
        { "000000000000000000000000010000000000000000000000", "00000000000000000000000000000000", "c52fecb8edda2d9bf3e5856231b87f6f" },
        { "000000000000000080000000000000000000000000000000", "00000000000000000000000000000000", "ebc56a2ab4dc394c8409ebc529103c09" },
        { "000000000040000000000000000000000000000000000000", "00000000000000000000000000000000", "fe2893a03d01523df7bcf0ec76a71e76" },
        { "000020000000000000000000000000000000000000000000", "00000000000000000000000000000000", "53a6eaa591c754b9afb8e14b39bffe79" },
        { "000000000000000000000000000000000000000000000000", "00000000000000000000000000000010", "97580203aace7e6f0deb71bc631d9e40" },
        { "000000000000000000000000000000000000000000000000", "00000000000000000000000008000000", "3734062f8fcf37fbd1c48b5aaef00c5f" },
        { "000000000000000000000000000000000000000000000000", "00000000000000000004000000000000", "8a46b1349ae83730266ebfb1d62ba1eb" },
        { "000000000000000000000000000000000000000000000000", "00000000000002000000000000000000", "629ee820f46138558fe7aa6d547f971e" },
        { "000000000000000000000000000000000000000000000000", "00000001000000000000000000000000", "1909b5b407cb28e7050f8889104b73f5" },
        { "8899aabbccddeeffffeeddccbbaa99887766554433221100", "1032547698badcfeefcdab8967452301", "da860842b720802bf404a4c71034879a" },
        { "8899aabbccddeeffffeeddccbbaa99887766554433221100", "b2696bd0d98c17953e4239225d27202c", "1032547698badcfeefcdab8967452301" },
        { "0000000000000000000000000000000000000000000000000000000000000000", "d095576fcea3e3a7ed98d9f29073d78e", "b90ee5862de69168f2bdd5125b45472b" },
        { "0000000000000000000000000000000000000000000000000000000000000000", "b03def269b39d69e0eb67b873cf2b80c", "b226452f5e395b90e46e5ca8f72916db" },
        { "0000000000000000000000000000000000000000000000000000000000000000", "bd6f5aba7c56cd8f7f94d9fd482faf4b", "1ed91ffaf9975638253641d2826a91b1" },
        { "0000000000000000000000000000000000000000000000000000000000000020", "00000000000000000000000000000000", "284cdf6476175b6bb414e7fac09cd404" },
        { "0000000000000000000000000000000000000000000000000000000010000000", "00000000000000000000000000000000", "c7fb67aaa9f7417dc5977b57b723d278" },
        { "0000000000000000000000000000000000000000000000000008000000000000", "00000000000000000000000000000000", "aab1879d98592963b8f90c8f06804207" },
        { "0000000000000000000000000000000000000000000004000000000000000000", "00000000000000000000000000000000", "adcafb490dd340784f084779ce182ffe" },
        { "0000000000000000000000000000000000000002000000000000000000000000", "00000000000000000000000000000000", "9f570dd55188193525d0c0244cba2cfd" },
        { "0000000000000000000000000000000001000000000000000000000000000000", "00000000000000000000000000000000", "3620b17ae6a993d09618b8768266bae9" },
        { "0000000000000000000000008000000000000000000000000000000000000000", "00000000000000000000000000000000", "5f3db2dee7074dae2340174109d6bef0" },
        { "0000000000000000004000000000000000000000000000000000000000000000", "00000000000000000000000000000000", "f2398f417c685fe664735e29db29bba9" },
        { "0000000000002000000000000000000000000000000000000000000000000000", "00000000000000000000000000000000", "f939cb3d8316b59600f164234e78d228" },
        { "0000001000000000000000000000000000000000000000000000000000000000", "00000000000000000000000000000000", "eff062af33726c788d261fbfdda15109" },
        { "0800000000000000000000000000000000000000000000000000000000000000", "00000000000000000000000000000000", "ec9d6557eed58e6cf89a746bbdb6c9b7" },
        { "0000000000000000000000000000000000000000000000000000000000000000", "00000000000000000000000000040000", "63e94b466c955b7204285e418a156b29" },
        { "0000000000000000000000000000000000000000000000000000000000000000", "00000000000000000000020000000000", "4d1ba08eb1e30f2a3b3e5d1dae9792a9" },
        { "0000000000000000000000000000000000000000000000000000000000000000", "00000000000000010000000000000000", "a7126988773129d5f6cc330c1a0ef30b" },
        { "0000000000000000000000000000000000000000000000000000000000000000", "00000080000000000000000000000000", "c02ed6499331af8c6cf30a63bb5e89ca" },
        { "0000000000000000000000000000000000000000000000000000000000000000", "40000000000000000000000000000000", "893bf67b1a845579c8fadc05bfdc0894" },
        { "00112233445566778899aabbccddeeffffeeddccbbaa99887766554433221100", "1032547698badcfeefcdab8967452301", "93df9a3cafe387bd999eebe393a17fca" },
    };
    for (auto const& v : ecb_vectors) {
        SCOPED_TRACE(v[0]);
        auto key = from_hex(v[0]);
        DATAFORGE_TEST(base16l | int8 | serpent(key, ecb(padding_type::none)) / int8 | base16l, v[1], v[2]);
        DATAFORGE_TEST(base16l | int8 / serpent(key, ecb(padding_type::none)) | int8 | base16l, v[2], v[1]);
    }

    // Linux crypto/testmgr.h serpent_tv_template (ECB; the first key is empty)
    {
        const std::string_view kecb[][4] = {
            { "", "",
              "000102030405060708090a0b0c0d0e0f",
              "1207fcce9bd0d6476ae98fbed143a0e2" },
            { "000102030405060708090a0b0c0d0e0f", "",
              "000102030405060708090a0b0c0d0e0f",
              "4c7d8a328072a22c823e4a1f3acda16d" },
            { "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "",
              "000102030405060708090a0b0c0d0e0f",
              "de269ff833e432b85b2e88d2701ce75c" },
            { "00000000000000000000000000000080", "",
              "00000000000000000000000000000000",
              "ddd26b98a5ffd82c05345a9dadbfaf49" },
            { "85623f1cf9d61cf9d6b3906d4a906d4a2704e12704e1be9b78be9b7855320f55", "",
              "56ed841b8f26bd31c85ff66a01980ca33ad145dc730a7e15ac20b74ee559f0871e9229c034cb62f96d049b0fa63dd448"
              "df760d8118af23ba51e85cf38a21952cc337ce65fc70079e12a940d74be27910841bb226bd54eb5ff68d01982fc63ad1"
              "68ff730aa115ac43da4ee57c13871eb529c057ee62f990049b32c93dd46b02760da418af46dd51e87f168a21b82cc35a"
              "f165fc93079e35cc40d76e057910a71bb249e054eb82198d24bb2fc65df468ff960aa138cf43da71087c13aa1eb54ce3"
              "57ee851c9027be32c960f76b02990da43bd246dd740b7f16ad21b84fe65af1881f932ac135cc63fa6e059c10a73ed549"
              "e0770e8219b024bb52e95df48b22962dc438cf66fd71089f13aa41d84ce37a11851cb327be55ec60f78e029930c73bd2"
              "6900740ba216ad44db4fe67d14881fb62ac158ef63fa91059c33ca3ed56c03770ea519b047de52e980178b22b92dc45b"
              "f266fd94089f36cd41d86f067a11a81cb34ae155ec831a8e25bc30c75ef56900970ba239d044db72097d14ab1fb64de4"
              "58ef861d9128bf33ca61f86c039a0ea53cd347de750c8017ae22b950e75bf28920942bc236cd64fb6f069d11a83fd64a"
              "e1780f831ab125bc53ea5ef58c00972ec539d067fe7209a014ab42d94de47b12861db428bf56ed61f88f039a31c83cd3"
              "6a01750ca317ae45dc50e77e158920b7",
              "fbb05ddec0fefcebb1801043de6270bdfa8a93ea6bf7c5d70cd1bb2925144c2277a63800dbb9e207d1ac82baea67aa39"
              "9934895b54e912133b04e51242c579ab0dc73c582da398f6e4619e170bcee8aab56c1a3a6752816a04ff8a1b96fee687"
              "3cd4397d369b03d5b6a0753c83e61c739d742b77532de5bd69da7a01f56a703930d42cf28e064b39b3121db31746e6d6"
              "b6313634383c1d699f47289a1d9670548e88cbe0f56aae0a3cd5931c21c9143a239c9b79c775c839a6ac659a9937af6d"
              "bdb532fdd89c957bc66a8064eaef6d3fa9fe5b16a3cf32c8ef5022209330bee2380565afbab6e472a9ee054288bd9d49"
              "ad93ca4d4511434db8f5742b48e721e44e3a4cde657a5aad86e623ec6ba717e6f6a1ac29aef99b6973656551d60b4e8c"
              "17159db0cfb2422b51c303e8b77d2d39e8109316c8684c60877014d00157cb421359b17f124fbbc7bd2bd4a912264fde"
              "fd72ecd76f9714900e3713e6671de5fe9e183c8f3a3f599b718005353f400b2176e5ef426cdb31055f05cf14e3f061a2"
              "49035e772e20baa1af4651c02bc4641e65cc51580adff05f759f48cd81ecc3f6edc94b7b4e2623e1bbe9830bcfe4de00"
              "48ffbf6cb47216efc746ee488cb8af459176e76e653d158610f8db66977c434d79124ece06d1d16a34c1c9f2284acd02"
              "75559bff3673ab7cf4462eebacf3d2b7" },
        };
        for (auto const& v : kecb) {
            SCOPED_TRACE(v[0]);
            auto key = from_hex(v[0]);
            auto iv = from_hex(v[1]);
            DATAFORGE_TEST(base16l | int8 | serpent(key, ecb(padding_type::none)) / int8 | base16l, v[2], v[3]);
            DATAFORGE_TEST(base16l | int8 / serpent(key, ecb(padding_type::none)) | int8 | base16l, v[3], v[2]);
        }
    }

    // Linux crypto/testmgr.h serpent_cbc_tv_template (CBC)
    {
        const std::string_view kcbc[][4] = {
            { "85623f1cf9d61cf9d6b3906d4a906d4a2704e12704e1be9b78be9b7855320f55", "e22489ee53b81d5fc4298ef3359aff64",
              "56ed841b8f26bd31c85ff66a01980ca33ad145dc730a7e15ac20b74ee559f0871e9229c034cb62f96d049b0fa63dd448"
              "df760d8118af23ba51e85cf38a21952cc337ce65fc70079e12a940d74be27910841bb226bd54eb5ff68d01982fc63ad1"
              "68ff730aa115ac43da4ee57c13871eb529c057ee62f990049b32c93dd46b02760da418af46dd51e87f168a21b82cc35a"
              "f165fc93079e35cc40d76e057910a71bb249e054eb82198d24bb2fc65df468ff960aa138cf43da71087c13aa1eb54ce3"
              "57ee851c9027be32c960f76b02990da43bd246dd740b7f16ad21b84fe65af1881f932ac135cc63fa6e059c10a73ed549"
              "e0770e8219b024bb52e95df48b22962dc438cf66fd71089f13aa41d84ce37a11851cb327be55ec60f78e029930c73bd2"
              "6900740ba216ad44db4fe67d14881fb62ac158ef63fa91059c33ca3ed56c03770ea519b047de52e980178b22b92dc45b"
              "f266fd94089f36cd41d86f067a11a81cb34ae155ec831a8e25bc30c75ef56900970ba239d044db72097d14ab1fb64de4"
              "58ef861d9128bf33ca61f86c039a0ea53cd347de750c8017ae22b950e75bf28920942bc236cd64fb6f069d11a83fd64a"
              "e1780f831ab125bc53ea5ef58c00972ec539d067fe7209a014ab42d94de47b12861db428bf56ed61f88f039a31c83cd3"
              "6a01750ca317ae45dc50e77e158920b7",
              "80cf11411ab94b9cffb76ceaf0af776e7175959d4e1ccfad8134e98fae5a911c3863357e79180ae8670676d5ff222fda"
              "b62d5713b63cbc97fe537535977f51eadf5de89dccd9aee76267ff04c218225f2e06c1e226cdc61ee52c4e8723ddf041"
              "08a5b43e071e0bbb7284f80a3f385e911526e1dba43d74d2411e3fa9c67d2aab27df891d863ef75af6e30fc76b4c967c"
              "2d12a50592cbd74a4d1e8821e163b4fc4af2cd35b9d770975a5e7e965220dc25e96b36b4e098852c3cd2f7788a73269b"
              "af0b11e84d6723e977df58f66f9ea4c510a1820e80a08f4ba1c012544ec920921100104eb37cca63e53fd34137cd74b7"
              "a57c61b80b7a7f4dfe967d1bbe6037b781926667151e399852c0f469c0994f5a2e32ad7c8be9ad0555f90a1f975cfa2b"
              "f499763a6e4de14c144e6f87ee1a85a396c66649da0d71ac040546d3900f646401662c625d34d1cb3a24ce95efae2c97"
              "0e0c1d3649ebe93d62a619289e26b43fd755423ccd720af07de9954586edb1e08de9c5861324287d74efca50127e648f"
              "1bf55bfee2acfae7bd388c1120efb1aa7be5e578ad9d2da28edd48b3ef18927ee6750d546411a33adb970fd3df07d37e"
              "1ed187e474bb46f4ba232d8d290712cf34cd727f0130e7a0f8dda808f0bcb1a2cce16b5fbeeaf1e402c4affaad31f4bf"
              "fc66aa37f237396bbc083aa229b3dfd1" },
        };
        for (auto const& v : kcbc) {
            SCOPED_TRACE(v[0]);
            auto key = from_hex(v[0]);
            auto iv = from_hex(v[1]);
            DATAFORGE_TEST(base16l | int8 | serpent(key, cbc(iv, padding_type::none)) / int8 | base16l, v[2], v[3]);
            DATAFORGE_TEST(base16l | int8 / serpent(key, cbc(iv, padding_type::none)) | int8 | base16l, v[3], v[2]);
        }
    }

    // Linux crypto/testmgr.h serpent_ctr_tv_template (CTR, a 128-bit big-endian counter)
    {
        const std::string_view kctr[][4] = {
            { "85623f1cf9d61cf9d6b3906d4a906d4a2704e12704e1be9b78be9b7855320f55", "e22489ee53b81d5fc4298ef3359aff64",
              "56ed841b8f26bd31c85ff66a01980ca33ad145dc730a7e15ac20b74ee559f0871e9229c034cb62f96d049b0fa63dd448"
              "df760d8118af23ba51e85cf38a21952cc337ce65fc70079e12a940d74be27910841bb226bd54eb5ff68d01982fc63ad1"
              "68ff730aa115ac43da4ee57c13871eb529c057ee62f990049b32c93dd46b02760da418af46dd51e87f168a21b82cc35a"
              "f165fc93079e35cc40d76e057910a71bb249e054eb82198d24bb2fc65df468ff960aa138cf43da71087c13aa1eb54ce3"
              "57ee851c9027be32c960f76b02990da43bd246dd740b7f16ad21b84fe65af1881f932ac135cc63fa6e059c10a73ed549"
              "e0770e8219b024bb52e95df48b22962dc438cf66fd71089f13aa41d84ce37a11851cb327be55ec60f78e029930c73bd2"
              "6900740ba216ad44db4fe67d14881fb62ac158ef63fa91059c33ca3ed56c03770ea519b047de52e980178b22b92dc45b"
              "f266fd94089f36cd41d86f067a11a81cb34ae155ec831a8e25bc30c75ef56900970ba239d044db72097d14ab1fb64de4"
              "58ef861d9128bf33ca61f86c039a0ea53cd347de750c8017ae22b950e75bf28920942bc236cd64fb6f069d11a83fd64a"
              "e1780f831ab125bc53ea5ef58c00972ec539d067fe7209a014ab42d94de47b12861db428bf56ed61f88f039a31c83cd3"
              "6a01750ca317ae45dc50e77e158920b7",
              "8468ecf21c8820ca3769e33a2285484670aa25b4cd8b044e8d152b98df7b6db9e04a730065b61a0d5c60df34dc604cdf"
              "b51f268cdac111a880fa377a89aaae7b926eb9dcc9624f880a5d972f6bac037c22f6555afa35a517a15c5e2b632db991"
              "3e8326004ed5bece79c43dfc70a0ad96ba582a1cdfc23aa57cb51289edbfb609134f7d613c5c27fc5de14fa1eab3cab9"
              "e6d09781ded1fb8a30dba35dec250b8671c8a767e8bc7d4cae82d3733109cbb34dd4c08a2bfaa655390abc6e75abc2e2"
              "8af226cd633835f7ae1283cd8a9e7e4cfe4dd7ce5c6e4cafe3cd76a787a1547cec32c7832afff8ea87b247a39dc29ca2"
              "b72c7c1a24cb8861ffa71a1601dd4bfc2ee048670942cc91be2038c05e3b9500a196660b8ae99ef76b340a51c03beb71"
              "0797384b5c569867789cd00e2bb5679075f8fe6d4e85cc0d1806159d5a101337a3d668a2df7ec712c90d4d91b02a55ff"
              "6f7313df28b52a2ce4fc20d9f17a82b1cb57b63d8cf48e2737dc35f3790153a47b37de7c04ae50db9b1e8c07a7524950"
              "342565dda98f7ebd7ac936aede214864c202babe111e3d9c9852cc04bd5e612610d321d96e2598778e9863f6f652fb13"
              "aa30f2b9a44353391c97077e6bff3d43a6716b668f583f7190474092e669d19634b33be543e4d556b2e67e867a12175b"
              "30f39b0dfa57e4504053778c15f88d13" },
            { "85623f1cf9d61cf9d6b3906d4a906d4a2704e12704e1be9b78be9b7855320f55", "e22489ee53b81d5fc4298ef3359aff64",
              "56ed841b8f26bd31c85ff66a01980ca33ad145dc730a7e15ac20b74ee559f0871e9229c034cb62f96d049b0fa63dd448"
              "df760d8118af23ba51e85cf38a21952cc337ce65fc70079e12a940d74be27910841bb226bd54eb5ff68d01982fc63ad1"
              "68ff730aa115ac43da4ee57c13871eb529c057ee62f990049b32c93dd46b02760da418af46dd51e87f168a21b82cc35a"
              "f165fc93079e35cc40d76e057910a71bb249e054eb82198d24bb2fc65df468ff960aa138cf43da71087c13aa1eb54ce3"
              "57ee851c9027be32c960f76b02990da43bd246dd740b7f16ad21b84fe65af1881f932ac135cc63fa6e059c10a73ed549"
              "e0770e8219b024bb52e95df48b22962dc438cf66fd71089f13aa41d84ce37a11851cb327be55ec60f78e029930c73bd2"
              "6900740ba216ad44db4fe67d14881fb62ac158ef63fa91059c33ca3ed56c03770ea519b047de52e980178b22b92dc45b"
              "f266fd94089f36cd41d86f067a11a81cb34ae155ec831a8e25bc30c75ef56900970ba239d044db72097d14ab1fb64de4"
              "58ef861d9128bf33ca61f86c039a0ea53cd347de750c8017ae22b950e75bf28920942bc236cd64fb6f069d11a83fd64a"
              "e1780f831ab125bc53ea5ef58c00972ec539d067fe7209a014ab42d94de47b12861db428bf56ed61f88f039a31c83cd3"
              "6a01750ca317ae45dc50e77e158920b72bc259",
              "8468ecf21c8820ca3769e33a2285484670aa25b4cd8b044e8d152b98df7b6db9e04a730065b61a0d5c60df34dc604cdf"
              "b51f268cdac111a880fa377a89aaae7b926eb9dcc9624f880a5d972f6bac037c22f6555afa35a517a15c5e2b632db991"
              "3e8326004ed5bece79c43dfc70a0ad96ba582a1cdfc23aa57cb51289edbfb609134f7d613c5c27fc5de14fa1eab3cab9"
              "e6d09781ded1fb8a30dba35dec250b8671c8a767e8bc7d4cae82d3733109cbb34dd4c08a2bfaa655390abc6e75abc2e2"
              "8af226cd633835f7ae1283cd8a9e7e4cfe4dd7ce5c6e4cafe3cd76a787a1547cec32c7832afff8ea87b247a39dc29ca2"
              "b72c7c1a24cb8861ffa71a1601dd4bfc2ee048670942cc91be2038c05e3b9500a196660b8ae99ef76b340a51c03beb71"
              "0797384b5c569867789cd00e2bb5679075f8fe6d4e85cc0d1806159d5a101337a3d668a2df7ec712c90d4d91b02a55ff"
              "6f7313df28b52a2ce4fc20d9f17a82b1cb57b63d8cf48e2737dc35f3790153a47b37de7c04ae50db9b1e8c07a7524950"
              "342565dda98f7ebd7ac936aede214864c202babe111e3d9c9852cc04bd5e612610d321d96e2598778e9863f6f652fb13"
              "aa30f2b9a44353391c97077e6bff3d43a6716b668f583f7190474092e669d19634b33be543e4d556b2e67e867a12175b"
              "30f39b0dfa57e4504053778c15f88d1338e2e5" },
            { "85623f1cf9d61cf9d6b3906d4a906d4a2704e12704e1be9b78be9b7855320f55", "fffffffffffffffffffffffffffffffd",
              "56ed841b8f26bd31c85ff66a01980ca33ad145dc730a7e15ac20b74ee559f0871e9229c034cb62f96d049b0fa63dd448"
              "df760d8118af23ba51e85cf38a21952cc337ce65fc70079e12a940d74be27910841bb226bd54eb5ff68d01982fc63ad1"
              "68ff730aa115ac43da4ee57c13871eb529c057ee62f990049b32c93dd46b02760da418af46dd51e87f168a21b82cc35a"
              "f165fc93079e35cc40d76e057910a71bb249e054eb82198d24bb2fc65df468ff960aa138cf43da71087c13aa1eb54ce3"
              "57ee851c9027be32c960f76b02990da43bd246dd740b7f16ad21b84fe65af1881f932ac135cc63fa6e059c10a73ed549"
              "e0770e8219b024bb52e95df48b22962dc438cf66fd71089f13aa41d84ce37a11851cb327be55ec60f78e029930c73bd2"
              "6900740ba216ad44db4fe67d14881fb62ac158ef63fa91059c33ca3ed56c03770ea519b047de52e980178b22b92dc45b"
              "f266fd94089f36cd41d86f067a11a81cb34ae155ec831a8e25bc30c75ef56900970ba239d044db72097d14ab1fb64de4"
              "58ef861d9128bf33ca61f86c039a0ea53cd347de750c8017ae22b950e75bf28920942bc236cd64fb6f069d11a83fd64a"
              "e1780f831ab125bc53ea5ef58c00972ec539d067fe7209a014ab42d94de47b12861db428bf56ed61f88f039a31c83cd3"
              "6a01750ca317ae45dc50e77e158920b7",
              "069af8b4538862fc68b82edfc1050f3daf4d95aec4e91cdcf62b8f9089f67e1aa6b9e4f4facae57e7128064fe80839da"
              "a50ec8c0b816e569e5caec4f632cc09b9f3e3979f0cd64354ad3c8a931cd485b923d8f3f96bdb318742a5d293f578fe2"
              "679ae0e5d44ae247bcf6eb14f38c20c27de2438186722eb139f695e11fcb76335b7d230f3a672a2fb9379ddd1f16a13c"
              "70fe52aa933cc446b1e5ffdaafe284fe2592b263bd4977b422a46ad504e045581c34967c030c13a20522e2cb5a350309"
              "40d28205ca5873f2295e0147133278be06b051db6c31a01c74bc8d25dff865d1383511264ab40632fad20777b3749880"
              "6159a89ff36f2abfe6a59ac46ba6496fbc47d9fbc6ef256596ac9fe4814bd8bad69bc96d5840810273444e436e37bb11"
              "e3f9b82fec7634ea90cdb72e0e3271e8bb4e0b98a417175b07b5823ac4e842515a4c4e7dbfc4c04f68b8c64a326f0bd7"
              "85ed6bfb72d2a58fbff9ac5950a80870ecbd0abfe587a1c2921478afe8ea2eddc1039aaa898b32465b1827ba46aa64de"
              "e3d5a3fc7b5b61db7edaec301719f880b55e27b5373a1f280773c363ceff8cfe814ef824f3b8c7e8169acc582f881c4b"
              "bb33a273f01c890edc34278998ce1ca2d8b890beec722813ac7bf1d07f7a2850b799658ac9c621347f679db72cccf517"
              "2b89acb0d71e47b061afd4636db82d20" },
        };
        for (auto const& v : kctr) {
            SCOPED_TRACE(v[0]);
            auto key = from_hex(v[0]);
            auto iv = from_hex(v[1]);
            DATAFORGE_TEST(base16l | int8 | serpent(key, ctr(iv)) / int8 | base16l, v[2], v[3]);
            DATAFORGE_TEST(base16l | int8 / serpent(key, ctr(iv)) | int8 | base16l, v[3], v[2]);
        }
    }

    // round trips through the other modes and GCM
    for (std::string_view khex : { "000102030405060708090a0b0c0d0e0f"sv, "000102030405060708090a0b0c0d0e0f1011121314151617"sv,
                                   "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"sv, "0102030405"sv }) {
        auto key = from_hex(khex);
        auto iv = from_hex("000102030405060708090a0b0c0d0e0f");
        std::vector<unsigned char> pt(53);
        for (size_t i = 0; i < pt.size(); ++i) pt[i] = static_cast<unsigned char>(i * 43 + 17);
        for (auto mode : { cbc(iv, padding_type::pkcs), ecb(padding_type::none), pcbc(iv, padding_type::pkcs), ctr(iv), cfb(iv), ofb(iv) }) {
            auto ct = from_hex(push_chunked(int8 | serpent(key, mode) / int8, pt, 5));
            EXPECT_EQ(push_chunked(serpent(key, mode) | int8, ct, 7), to_hex(pt)) << static_cast<int>(mode.cmt);
        }
        auto gct = from_hex(push_chunked(int8 | serpent(key, gcm(iv, pt)) / int8, pt, 9));
        EXPECT_EQ(gct.size(), pt.size() + 16);
        EXPECT_EQ(push_chunked(serpent(key, gcm(iv, pt)) | int8, gct, 4), to_hex(pt));
        gct[0] ^= 1;
        CONV_PUSH_EXCEPTION_TEST(serpent(key, gcm(iv, pt)) | int8, gct, "authentication failed");
    }

    // a short key is padded with 0x01 and zeros: a 31-byte key equals the 32-byte one ending with 01
    {
        auto pt = from_hex("00112233445566778899aabbccddeeff");
        auto k31 = from_hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e");
        auto k32 = from_hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e01");
        EXPECT_EQ(push_chunked(int8 | serpent(k31, ecb(padding_type::none)) / int8, pt, 16), push_chunked(int8 | serpent(k32, ecb(padding_type::none)) / int8, pt, 16));
    }

    EXPECT_THROW_PREFIX((void)push_chunked(int8 | serpent(from_hex(std::string(66, '0')), ecb()) / int8, from_hex("00"), 1), "serpent: wrong key size");
}


// CAST-128 (CAST5): RFC 2144 B.1 and the B.2 maintenance test, the Linux kernel ECB, CBC and CTR vectors
void cast5_test()
{
    // Linux crypto/testmgr.h cast5_tv_template (ECB; the first three are RFC 2144 B.1)
    {
        const std::string_view kecb[][4] = {
            { "0123456712345678234567893456789a", "",
              "0123456789abcdef",
              "238b4fe5847e44b2" },
            { "01234567123456782345", "",
              "0123456789abcdef",
              "eb6a711a2c02271b" },
            { "0123456712", "",
              "0123456789abcdef",
              "7ac816d16e9b302e" },
            { "85623f1cf9d61cf9d6b3906d4a906d4a", "",
              "56ed841b8f26bd31c85ff66a01980ca33ad145dc730a7e15ac20b74ee559f0871e9229c034cb62f96d049b0fa63dd448"
              "df760d8118af23ba51e85cf38a21952cc337ce65fc70079e12a940d74be27910841bb226bd54eb5ff68d01982fc63ad1"
              "68ff730aa115ac43da4ee57c13871eb529c057ee62f990049b32c93dd46b02760da418af46dd51e87f168a21b82cc35a"
              "f165fc93079e35cc40d76e057910a71bb249e054eb82198d24bb2fc65df468ff960aa138cf43da71087c13aa1eb54ce3"
              "57ee851c9027be32c960f76b02990da43bd246dd740b7f16ad21b84fe65af1881f932ac135cc63fa6e059c10a73ed549"
              "e0770e8219b024bb52e95df48b22962dc438cf66fd71089f13aa41d84ce37a11851cb327be55ec60f78e029930c73bd2"
              "6900740ba216ad44db4fe67d14881fb62ac158ef63fa91059c33ca3ed56c03770ea519b047de52e980178b22b92dc45b"
              "f266fd94089f36cd41d86f067a11a81cb34ae155ec831a8e25bc30c75ef56900970ba239d044db72097d14ab1fb64de4"
              "58ef861d9128bf33ca61f86c039a0ea53cd347de750c8017ae22b950e75bf28920942bc236cd64fb6f069d11a83fd64a"
              "e1780f831ab125bc53ea5ef58c00972ec539d067fe7209a014ab42d94de47b12861db428bf56ed61f88f039a31c83cd3"
              "6a01750ca317ae45dc50e77e158920b7",
              "8dfc819ccbaa5a1c7e95cf40ab4d6fead3d9b09ab7c7e02ed13934928ffa14f1d5d27b591f3528c220d94206c90b1004"
              "f879cd3286754cb67b1c52b19164224b13c7ae980eb5cf6f3ff44396730da205dbfd28902c56b9375b690cad8467ff15"
              "4ad4a7d3dd99473aed3435786b91c932e1bfbcb404856a39c0ba51d00f4ed1e21cfd0e0507f410eda217fff564c61a22"
              "ad78e7d711e999b9aaec6ff83bbfce7793e8ad1d506caebcba5c80d19165511be80acd9996713db678753755c1f59040"
              "34f47ec8cc3a5f6e36a1a1c23a72428e0e3788e8ce83cbade0697750c70c99ca195b30259aef9b0cef8f744ccf494eb9"
              "c5ae9e2e789ab948d581e4371dbf27d9c5d66543458cbbb655f406bb49538b1b07a996695bcb0fbc9385900f0a68402a"
              "95ed2d88bf71d0bbecb0776c79fc3c05493fb824ef8e09a21def920296d47fc803b2cadb175c52cfdd703763aaa58320"
              "5202f6b9e76e0ab67903a0daa37921bde3373ac0f72c32be8be8a600c732d506bbe3ab062182b83231342aa71f6499bf"
              "fada3d75f748d5484b527ef67cab6759c5dca8c663854adff0405fcfe35852677a2432c5ec9ea96f5856dd941f718df4"
              "6eff2ca7a5d8baaf1d8ba246b5c49f578dd8b33c020dbb84c7bdb49a6ebbb1379579c4a7ea1ddc335d0b3f038f30f9ae"
              "4ffe249c9a02e557f5bc25d60256571c" },
        };
        for (auto const& v : kecb) {
            SCOPED_TRACE(v[0]);
            auto key = from_hex(v[0]);
            auto iv = from_hex(v[1]);
            DATAFORGE_TEST(base16l | int8 | cast5(key, ecb(padding_type::none)) / int8 | base16l, v[2], v[3]);
            DATAFORGE_TEST(base16l | int8 / cast5(key, ecb(padding_type::none)) | int8 | base16l, v[3], v[2]);
        }
    }

    // Linux crypto/testmgr.h cast5_cbc_tv_template (CBC)
    {
        const std::string_view kcbc[][4] = {
            { "85623f1cf9d61cf9d6b3906d4a906d4a", "e22489ee53b81d5f",
              "56ed841b8f26bd31c85ff66a01980ca33ad145dc730a7e15ac20b74ee559f0871e9229c034cb62f96d049b0fa63dd448"
              "df760d8118af23ba51e85cf38a21952cc337ce65fc70079e12a940d74be27910841bb226bd54eb5ff68d01982fc63ad1"
              "68ff730aa115ac43da4ee57c13871eb529c057ee62f990049b32c93dd46b02760da418af46dd51e87f168a21b82cc35a"
              "f165fc93079e35cc40d76e057910a71bb249e054eb82198d24bb2fc65df468ff960aa138cf43da71087c13aa1eb54ce3"
              "57ee851c9027be32c960f76b02990da43bd246dd740b7f16ad21b84fe65af1881f932ac135cc63fa6e059c10a73ed549"
              "e0770e8219b024bb52e95df48b22962dc438cf66fd71089f13aa41d84ce37a11851cb327be55ec60f78e029930c73bd2"
              "6900740ba216ad44db4fe67d14881fb62ac158ef63fa91059c33ca3ed56c03770ea519b047de52e980178b22b92dc45b"
              "f266fd94089f36cd41d86f067a11a81cb34ae155ec831a8e25bc30c75ef56900970ba239d044db72097d14ab1fb64de4"
              "58ef861d9128bf33ca61f86c039a0ea53cd347de750c8017ae22b950e75bf28920942bc236cd64fb6f069d11a83fd64a"
              "e1780f831ab125bc53ea5ef58c00972ec539d067fe7209a014ab42d94de47b12861db428bf56ed61f88f039a31c83cd3"
              "6a01750ca317ae45dc50e77e158920b7",
              "0528ce619080e178b92a977cb083d81ade587fd7fd72b8fbdaf06e77144782ba290e256eb439d97f05a7a73ac15d9e39"
              "a7fb0d0500f3586760ec737746859b6a083ebe59fbe49634b405491a9743ada0a91e6e74f194eca8b58a20ea896b19aa"
              "a7f1336790230dee81d5784fd363ea46b5b26ebbca760610962a0abaf9415a1d367c56145483faa127ddba8a9029d6a6"
              "fa483e1e236e98a8a7d967925c13b471a8aa894aa4b3497c7d7fce6f292e7e37c85260d9e7ca6098edcde86083ad344d"
              "964a992bb71475666c2c1aba4bbb4956e186a20ed0f007d31838099c0e8b86079012374927986918b0ccfbd3bd04a085"
              "4b229707b697e9950f8836a94400c6e927535c5b1fd3e2eed0cd6330a9c0dd49fe16a4070de25d97de89ba2ef3a95ebe"
              "03550e02414a4506beea32f2dc915c20940230d2fc29fa8e34a031b834baae54b5881fdc43dc229fdcced3faa4a8bc8a"
              "c75a4321a5b1dbc3843bb49bb5a7f10ab637211955c2bd994924bb7cb38eefd23acfa031280e25a211b418171a659256"
              "e8e0529c61182ab11a0122451762526c9144cf98c7c0792632666f237f9436883cc9d0b7453031863dc6a39862841a8b"
              "1688c7a3e94fe086a493a8345acadfca4638d2f4e02d1ec97cef53b7607241bf29008702af444cb78cf53f19f48045a7"
              "155fdbe9b183d2e61d1866445b8f14eb" },
        };
        for (auto const& v : kcbc) {
            SCOPED_TRACE(v[0]);
            auto key = from_hex(v[0]);
            auto iv = from_hex(v[1]);
            DATAFORGE_TEST(base16l | int8 | cast5(key, cbc(iv, padding_type::none)) / int8 | base16l, v[2], v[3]);
            DATAFORGE_TEST(base16l | int8 / cast5(key, cbc(iv, padding_type::none)) | int8 | base16l, v[3], v[2]);
        }
    }

    // Linux crypto/testmgr.h cast5_ctr_tv_template (CTR, a 64-bit big-endian counter)
    {
        const std::string_view kctr[][4] = {
            { "85623f1cf9d61cf9d6b3906d4a906d4a", "e22489ee53b81d5f",
              "56ed841b8f26bd31c85ff66a01980ca33a",
              "ffc42e823df8a8397c52c4d3bb62c6a80c" },
            { "85623f1cf9d61cf9d6b3906d4a906d4a", "e22489ee53b81d5f",
              "56ed841b8f26bd31c85ff66a01980ca33ad145dc730a7e15ac20b74ee559f0871e9229c034cb62f96d049b0fa63dd448"
              "df760d8118af23ba51e85cf38a21952cc337ce65fc70079e12a940d74be27910841bb226bd54eb5ff68d01982fc63ad1"
              "68ff730aa115ac43da4ee57c13871eb529c057ee62f990049b32c93dd46b02760da418af46dd51e87f168a21b82cc35a"
              "f165fc93079e35cc40d76e057910a71bb249e054eb82198d24bb2fc65df468ff960aa138cf43da71087c13aa1eb54ce3"
              "57ee851c9027be32c960f76b02990da43bd246dd740b7f16ad21b84fe65af1881f932ac135cc63fa6e059c10a73ed549"
              "e0770e8219b024bb52e95df48b22962dc438cf66fd71089f13aa41d84ce37a11851cb327be55ec60f78e029930c73bd2"
              "6900740ba216ad44db4fe67d14881fb62ac158ef63fa91059c33ca3ed56c03770ea519b047de52e980178b22b92dc45b"
              "f266fd94089f36cd41d86f067a11a81cb34ae155ec831a8e25bc30c75ef56900970ba239d044db72097d14ab1fb64de4"
              "58ef861d9128bf33ca61f86c039a0ea53cd347de750c8017ae22b950e75bf28920942bc236cd64fb6f069d11a83fd64a"
              "e1780f831ab125bc53ea5ef58c00972ec539d067fe7209a014ab42d94de47b12861db428bf56ed61f88f039a31c83cd3"
              "6a01750ca317ae45dc50e77e158920b7",
              "ffc42e823df8a8397c52c4d3bb62c6a80c63a555e3f81c7fdc59f9a052ad83dfd53b534aaa1f4944e820ccf897e6e03c"
              "5ad283ecee253fcf0dc27980996eff7b64b07b86291d9f1710a5a5eb16559ee3881852564858d16be8746e48b02e6963"
              "32aaac26554594de302626e608822f5fa7159407752dc63a1ba039fbbab90656f69ff12f9bf3898b08c89d5e6b9509c7"
              "98b762a41d25fac562c85d6bb485887f3b29f9b4326269bf32b8ebfd0e26aaa344679020ac41df43c6c7199f2c2874eb"
              "3e7f7a805be40860c7c9713444ce05fda891a8445ed3892cae590f0788795326afaccb1d6f082562d0826566e42a291c"
              "9c645f499df862f9edc4135275dce4f9680f8acda68d75aa49a18686375c6b3d56e56fbe27c010f83c4d173514dc1ca0"
              "6eaed110dd8306c223d3c72715042c27dd1f2e97099c337dac501b2ec9520c144b78c4de076a12026ed74b91b9884d02"
              "c3b504bce067ca1822a1ae9a21efb20635cdec37702dfc1ea831e7fce58e886616b5c8452137bd24a9d536129f6e6780"
              "8754d5af97e115a711f0637be144141c0632058c6cdb9b366a6bad3a2755204c763643e81660b5f3df5ac6a569785951"
              "5468650684de3dae3891bdcca28aece69e83ae1e8e345dde91ce8fed40f7c88b9a134cad89979ed19101d72123281ecc"
              "8c98dbdefc7294aac00d96aa23f8fe13" },
        };
        for (auto const& v : kctr) {
            SCOPED_TRACE(v[0]);
            auto key = from_hex(v[0]);
            auto iv = from_hex(v[1]);
            DATAFORGE_TEST(base16l | int8 | cast5(key, ctr(iv)) / int8 | base16l, v[2], v[3]);
            DATAFORGE_TEST(base16l | int8 / cast5(key, ctr(iv)) | int8 | base16l, v[3], v[2]);
        }
    }


    // RFC 2144 B.2: one million iterations of a = (E(aL, b), E(aR, b)), b = (E(bL, a), E(bR, a))
    {
        auto a = from_hex("0123456712345678234567893456789a");
        auto b = a;
        for (int i = 0; i < 1000000; ++i) {
            cast5_encrypt_half(a.data(), b.data());
            cast5_encrypt_half(a.data() + 8, b.data());
            cast5_encrypt_half(b.data(), a.data());
            cast5_encrypt_half(b.data() + 8, a.data());
        }
        EXPECT_EQ(to_hex(a), "eea9d0a249fd3ba6b3436fb89d6dca92");
        EXPECT_EQ(to_hex(b), "b2c95eb00c31ad7180ac05b8e83d696e");
    }

    // round trips through the other modes, with the 5, 10, 11 and 16-byte keys (12 and 16 rounds)
    for (std::string_view khex : { "0102030405"sv, "0102030405060708090a"sv, "0102030405060708090a0b"sv, "000102030405060708090a0b0c0d0e0f"sv }) {
        auto key = from_hex(khex);
        auto iv = from_hex("0001020304050607");
        std::vector<unsigned char> pt(29);
        for (size_t i = 0; i < pt.size(); ++i) pt[i] = static_cast<unsigned char>(i * 47 + 19);
        for (auto mode : { cbc(iv, padding_type::pkcs), ecb(padding_type::pkcs), pcbc(iv, padding_type::pkcs), ctr(iv), cfb(iv), ofb(iv) }) {
            auto ct = from_hex(push_chunked(int8 | cast5(key, mode) / int8, pt, 5));
            EXPECT_EQ(push_chunked(cast5(key, mode) | int8, ct, 3), to_hex(pt)) << static_cast<int>(mode.cmt);
        }
    }

    EXPECT_THROW_PREFIX((void)push_chunked(int8 | cast5(from_hex("01020304"), ecb()) / int8, from_hex("00"), 1), "cast5: wrong key size");
    EXPECT_THROW_PREFIX((void)push_chunked(int8 | cast5(from_hex(std::string(34, '0')), ecb()) / int8, from_hex("00"), 1), "cast5: wrong key size");
}


// IDEA: the example of the IDEA paper (Lai, Massey), a sample of the Botan vectors, CBC and OFB
// computed with OpenSSL
void idea_test()
{
    const std::string_view ecb_vectors[][3] = {
        { "00010002000300040005000600070008", "0000000100020003", "11fbed2b01986de5" },
        { "ed1bcc9e9267925f3132ba3a8cf9b764", "7409000000000000", "e18315c171b83765" },
        { "00010002000300040005000600070008", "050a0f14191e2328", "7b7314925de59c09" },
        { "09f745f9d80e874001c4008995657b20", "4645d6fd4b431d49", "da31365f4fe20b03" },
        { "b023e8b5627738f655280ab14768569c", "0fc2061537f6cdb7", "dea26f56ab3d71e4" },
        { "cc287cf7e36f70591d5e67fcd7bf4bc9", "9cc6f4cf3ebf7246", "9bbf1e0d107a06f4" },
        { "8e5126bd9fe220ecbc2153cdeda49fd9", "1a0cb89b6e03e337", "7702bed5fbaf6e7b" },
        { "fedf724c31db14eb591c156c67ef6750", "35b116f3f4481906", "d001e3acd70af4ba" },
        { "b2bfd1313c129c13a35a4b59f608f930", "8307456c3ae8c4e8", "02c4f752d9bee3ac" },
        { "3e70468a0d26e01832f5a6e35d3fbd99", "5bd41996465764cb", "bceffe91a2f6fe87" },
        { "09853aee4b50b52b3086c3860b8bdf97", "8ff4bfd40b22e74e", "30c7a64c5c6861a5" },
        { "1e96a8a8bb01aa88feb15712f0a6da8d", "c26400002e57c5a4", "a08ad2ceb56a4b19" },
        { "abc74042e5b79998889438020acda9fb", "1a24d2868b8229c2", "b2a10b890dc9e641" },
        { "7a01c0b58b936543b8201d9aa9bc3163", "10a5f919718785bf", "b3e6ed4a5c006a75" },
        { "e1b6991593a5d361c08c3cb0812d6944", "862c924495ba12a7", "4c3660678af3ad0d" },
        { "39a2d8a3047c1dfacbeb37861e8b43d6", "35f3d96407c21ef9", "c7244325b6dd77f6" },
        { "527d10ed0649948237d77bb836b90312", "cc3e9f4728ac9653", "5a359381c542d310" },
        { "4c09c4df6b6cb3a0518e75a3110c00a6", "f912dc1d46120017", "8159899680cfb85d" },
        { "34243f927e529230dc4b5aa91d29b9a1", "5e29070652d84b8b", "afaf619c3c3b3ea9" },
        { "8475d6c9961a26235244a253fa965a97", "aca911063728c943", "0e11408aad0d31a9" },
        { "248a15a95f5ef2f53f7712fa6e9762b3", "f1f2db3bed1c265d", "83d9f9abfe402754" },
        { "d90c92a972c201d184f0c85cd21b0c96", "e4b7ec33c430f7be", "109b7807ce1e146d" },
        { "df597069ee83b6e29b0d298e0000ecb0", "6353feb6005c7715", "72195116b5244d9e" },
        { "5a11649d78f485a4c70a00009576b4ee", "083000bb9a0fffe9", "6a881071a5920d4b" },
        { "787b47b4ba5c7ae900000e3f96ffecdf", "00096c31ca9679bd", "3d1e54f215e69460" },
        { "66dee1483bd3000003917e8882d77bb0", "f4d0a7ba7db0000a", "c5426d2c403ed09d" },
        { "cbfc29e10000a00051235edaa9b4e90c", "579d81c500b37b08", "284761eca5ae4d8d" },
        { "92980000cbe225278a7b3c7a7de69a35", "a8e7005578c53974", "d0d4dd42ca42b8b7" },
        { "00004ef57c7e3a7ba01419c60c080f2d", "00a709fbf07436df", "3571e5635d0bf407" },
        { "63597101b3a8336fe99e8a76875b0000", "8890123697f5000c", "a95049d6ac47e7ae" },
        { "c13a59987aef8c4b4ec3a87700004629", "c9ecd9ea00fd7324", "3c929a746c599e13" },
        { "2af96d2e03087b4af6000000bcf73eda", "2eec00c410cc826f", "278a95bf49240e42" },
        { "f2cc3e9a54c972af00001ed95a7136dc", "00e3f77b95074963", "97d6fec499da8b04" },
        { "c4e9f884cff600006b2118dbd4c23172", "c201377f005800ac", "35886b5494d1077f" },
        { "87bd381600003de9342fed8f961d979c", "83daf01e0006cb29", "69143710ee5a8c73" },
        { "56cf000016bb754c80dcf86b50e0bce9", "ca4400fb5b4f3ccd", "f21ba22c66243d7f" },
        { "0000f2708a6d18d1baeeef6c618c0eec", "00940b86cb15dbcc", "91df44e34428321b" },
        { "5abf097e08456b3d2365c54d7ad80000", "4d2daad3fa020031", "7497f67ffe71486a" },
        { "df75364489ce5ca5499c1e9900007956", "85218e2800777319", "5d4d710b47111d9e" },
        { "4da603d49f6830e3b14f000001b18bfd", "dfee00e54435255e", "39cc7776bec81c90" },
        { "0098ec83bc69794459037f407f240900", "c779a209e5254e00", "030b0a813e7302e2" },
    };
    for (auto const& v : ecb_vectors) {
        SCOPED_TRACE(v[0]);
        auto key = from_hex(v[0]);
        DATAFORGE_TEST(base16l | int8 | idea(key, ecb(padding_type::none)) / int8 | base16l, v[1], v[2]);
        DATAFORGE_TEST(base16l | int8 / idea(key, ecb(padding_type::none)) | int8 | base16l, v[2], v[1]);
    }

    // openssl enc -idea-cbc / -idea-ofb -nopad -K 2bd6459f82c5b300952c49104881ff48 -iv f0e1d2c3b4a59687
    {
        auto key = from_hex("2bd6459f82c5b300952c49104881ff48");
        auto iv = from_hex("f0e1d2c3b4a59687");
        auto pt = "54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f672e2030313233"sv;
        auto cbc_ct = "0a6d1df0193936c7ea09fc759455827dc4840e83e766da0aac49fb96df4e91c571142747eaea87335a4ac7bdf6089854"sv;
        auto ofb_ct = "442e023f2ea97743ab07a50e8a9e90ab9a1dac3cc2058f98d74aa7f486268e36a957ce89ce126a111ceedb39d45bb41b81"sv;
        DATAFORGE_TEST(base16l | int8 | idea(key, cbc(iv, padding_type::none)) / int8 | base16l, pt.substr(0, 96), cbc_ct);
        DATAFORGE_TEST(base16l | int8 / idea(key, cbc(iv, padding_type::none)) | int8 | base16l, cbc_ct, pt.substr(0, 96));
        DATAFORGE_TEST(base16l | int8 | idea(key, ofb(iv)) / int8 | base16l, pt, ofb_ct);
        DATAFORGE_TEST(base16l | int8 / idea(key, ofb(iv)) | int8 | base16l, ofb_ct, pt);
    }

    // the decryption subkeys invert the multiplication with 0 (2^16) and 1 correctly: keys of 0 and ff bytes
    for (std::string_view khex : { "00000000000000000000000000000000"sv, "ffffffffffffffffffffffffffffffff"sv,
                                   "000102030405060708090a0b0c0d0e0f"sv }) {
        auto key = from_hex(khex);
        auto iv = from_hex("0001020304050607");
        std::vector<unsigned char> pt(29);
        for (size_t i = 0; i < pt.size(); ++i) pt[i] = static_cast<unsigned char>(i * 53 + 23);
        for (auto mode : { cbc(iv, padding_type::pkcs), ecb(padding_type::pkcs), pcbc(iv, padding_type::pkcs), ctr(iv), cfb(iv), ofb(iv) }) {
            auto ct = from_hex(push_chunked(int8 | idea(key, mode) / int8, pt, 5));
            EXPECT_EQ(push_chunked(idea(key, mode) | int8, ct, 3), to_hex(pt)) << static_cast<int>(mode.cmt);
        }
        std::vector<unsigned char> zeros(64, 0), ones(64, 0xff);
        for (auto const& p : { zeros, ones }) {
            auto ct = from_hex(push_chunked(int8 | idea(key, ecb(padding_type::none)) / int8, p, 8));
            EXPECT_EQ(push_chunked(idea(key, ecb(padding_type::none)) | int8, ct, 8), to_hex(p));
        }
    }

    EXPECT_THROW_PREFIX((void)push_chunked(int8 | idea(from_hex("0102030405060708"), ecb()) / int8, from_hex("00"), 1), "idea: wrong key size");
}

}

#endif // DATAFORGE_TEST_FULL_SUITE
