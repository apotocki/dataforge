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

}

#endif // DATAFORGE_TEST_FULL_SUITE
