/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#include "test_common.hpp"
#include "test_cipher_utils.hpp"

#include "dataforge/ciphers/kuznyechik.hpp"
#include "dataforge/ciphers/magma.hpp"
#include "dataforge/ciphers/belt.hpp"
#include "dataforge/ciphers/blowfish.hpp"
#include "dataforge/ciphers/rc2.hpp"
#include "dataforge/ciphers/rc5.hpp"
#include "dataforge/ciphers/rc6.hpp"
#include "dataforge/ciphers/des.hpp"
#include "dataforge/ciphers/aes.hpp"
#include "dataforge/base_xx/base16.hpp"
#include "dataforge/basic/filter.hpp"
#include "dataforge/basic/group.hpp"

#include <array>

#if DATAFORGE_TEST_FULL_SUITE

namespace dataforge {

using namespace std::literals::string_view_literals;

void rc2_test()
{
#if 1
    // zero input to encrypt -> zero output for zero & none paddings
    DATAFORGE_TEST(int8 | rc2("\0"sv, cipher_mode_type::ECB, ""_bs, padding_type::zero) / int8 | base16l, ""sv, ""sv);
    DATAFORGE_TEST(int8 | rc2("\0"sv, cipher_mode_type::ECB, ""_bs, padding_type::none) / int8 | base16l, ""sv, ""sv);
    DATAFORGE_TEST(int8 | rc2("\0"sv, cipher_mode_type::CBC, ""_bs, padding_type::zero) / int8 | base16l, ""sv, ""sv);
    DATAFORGE_TEST(int8 | rc2("\0"sv, cipher_mode_type::CBC, ""_bs, padding_type::none) / int8 | base16l, ""sv, ""sv);
    DATAFORGE_TEST(int8 | rc2("\0"sv, cipher_mode_type::CFB, ""_bs, padding_type::zero) / int8 | base16l, ""sv, ""sv);
    DATAFORGE_TEST(int8 | rc2("\0"sv, cipher_mode_type::CFB, ""_bs, padding_type::none) / int8 | base16l, ""sv, ""sv);
    DATAFORGE_TEST(int8 | rc2("\0"sv, cipher_mode_type::OFB, ""_bs, padding_type::zero) / int8 | base16l, ""sv, ""sv);
    DATAFORGE_TEST(int8 | rc2("\0"sv, cipher_mode_type::OFB, ""_bs, padding_type::none) / int8 | base16l, ""sv, ""sv);
    DATAFORGE_TEST(int8 | rc2("\0"sv, cipher_mode_type::CTR, ""_bs, padding_type::zero) / int8 | base16l, ""sv, ""sv);
    DATAFORGE_TEST(int8 | rc2("\0"sv, cipher_mode_type::CTR, ""_bs, padding_type::none) / int8 | base16l, ""sv, ""sv);
    DATAFORGE_TEST(int8 | rc2("\0"sv, cipher_mode_type::PCBC, ""_bs, padding_type::zero) / int8 | base16l, ""sv, ""sv);
    DATAFORGE_TEST(int8 | rc2("\0"sv, cipher_mode_type::PCBC, ""_bs, padding_type::none) / int8 | base16l, ""sv, ""sv);

    // zero input to deccrypt -> zero output for zero & none paddings
    DATAFORGE_TEST(base16l | int8 / rc2("\0"sv, cipher_mode_type::ECB, ""_bs, padding_type::zero) | int8, ""sv, ""sv);
    DATAFORGE_TEST(base16l | int8 / rc2("\0"sv, cipher_mode_type::ECB, ""_bs, padding_type::none) | int8, ""sv, ""sv);
    DATAFORGE_TEST(base16l | int8 / rc2("\0"sv, cipher_mode_type::CBC, ""_bs, padding_type::zero) | int8, ""sv, ""sv);
    DATAFORGE_TEST(base16l | int8 / rc2("\0"sv, cipher_mode_type::CBC, ""_bs, padding_type::none) | int8, ""sv, ""sv);
    DATAFORGE_TEST(base16l | int8 / rc2("\0"sv, cipher_mode_type::CFB, ""_bs, padding_type::zero) | int8, ""sv, ""sv);
    DATAFORGE_TEST(base16l | int8 / rc2("\0"sv, cipher_mode_type::CFB, ""_bs, padding_type::none) | int8, ""sv, ""sv);
    DATAFORGE_TEST(base16l | int8 / rc2("\0"sv, cipher_mode_type::OFB, ""_bs, padding_type::zero) | int8, ""sv, ""sv);
    DATAFORGE_TEST(base16l | int8 / rc2("\0"sv, cipher_mode_type::OFB, ""_bs, padding_type::none) | int8, ""sv, ""sv);
    DATAFORGE_TEST(base16l | int8 / rc2("\0"sv, cipher_mode_type::CTR, ""_bs, padding_type::zero) | int8, ""sv, ""sv);
    DATAFORGE_TEST(base16l | int8 / rc2("\0"sv, cipher_mode_type::CTR, ""_bs, padding_type::none) | int8, ""sv, ""sv);
    DATAFORGE_TEST(base16l | int8 / rc2("\0"sv, cipher_mode_type::PCBC, ""_bs, padding_type::zero) | int8, ""sv, ""sv);
    DATAFORGE_TEST(base16l | int8 / rc2("\0"sv, cipher_mode_type::PCBC, ""_bs, padding_type::none) | int8, ""sv, ""sv);

    // zero input to decrypt -> exception for pkcs paddings
    CONV_EXCEPTION_TEST(rc2("\0"sv, cipher_mode_type::ECB, ""_bs, padding_type::pkcs) | int8, ""sv, "insufficient input data");
    CONV_EXCEPTION_TEST(rc2("\0"sv, cipher_mode_type::CBC, ""_bs, padding_type::pkcs) | int8, ""sv, "insufficient input data");
    CONV_EXCEPTION_TEST(rc2("\0"sv, cipher_mode_type::CFB, ""_bs, padding_type::pkcs) | int8, ""sv, "insufficient input data");
    CONV_EXCEPTION_TEST(rc2("\0"sv, cipher_mode_type::OFB, ""_bs, padding_type::pkcs) | int8, ""sv, "insufficient input data");
    CONV_EXCEPTION_TEST(rc2("\0"sv, cipher_mode_type::CTR, ""_bs, padding_type::pkcs) | int8, ""sv, "insufficient input data");
    CONV_EXCEPTION_TEST(rc2("\0"sv, cipher_mode_type::PCBC, ""_bs, padding_type::pkcs) | int8, ""sv, "insufficient input data");

    // insufficient input to decrypt -> exception
    CONV_EXCEPTION_TEST(rc2("\0"sv, cipher_mode_type::ECB, ""_bs, padding_type::none) | int8, "\0"sv, "insufficient input data");
    CONV_EXCEPTION_TEST(rc2("\0"sv, cipher_mode_type::ECB, ""_bs, padding_type::zero) | int8, "\0"sv, "insufficient input data");
    CONV_EXCEPTION_TEST(rc2("\0"sv, cipher_mode_type::ECB, ""_bs, padding_type::pkcs) | int8, "\0"sv, "insufficient input data");
    CONV_EXCEPTION_TEST(rc2("\0"sv, cipher_mode_type::CBC, ""_bs, padding_type::none) | int8, "\0"sv, "insufficient input data");
    CONV_EXCEPTION_TEST(rc2("\0"sv, cipher_mode_type::CBC, ""_bs, padding_type::zero) | int8, "\0"sv, "insufficient input data");
    CONV_EXCEPTION_TEST(rc2("\0"sv, cipher_mode_type::CBC, ""_bs, padding_type::pkcs) | int8, "\0"sv, "insufficient input data");
    CONV_EXCEPTION_TEST(rc2("\0"sv, cipher_mode_type::PCBC, ""_bs, padding_type::none) | int8, "\0"sv, "insufficient input data");
    CONV_EXCEPTION_TEST(rc2("\0"sv, cipher_mode_type::PCBC, ""_bs, padding_type::zero) | int8, "\0"sv, "insufficient input data");
    CONV_EXCEPTION_TEST(rc2("\0"sv, cipher_mode_type::PCBC, ""_bs, padding_type::pkcs) | int8, "\0"sv, "insufficient input data");

    // empty string encode for pkcs
    DATAFORGE_TEST(int8 | rc2("\0"sv, cipher_mode_type::ECB, ""_bs, padding_type::pkcs) / int8 | base16l, ""sv, "dae7dbb8804e1f42"sv);
    DATAFORGE_TEST(base16l | int8 / rc2("\0"sv, cipher_mode_type::ECB, ""_bs, padding_type::pkcs) | int8, "dae7dbb8804e1f42"sv, ""sv);
    DATAFORGE_TEST(base16l | int8 / rc2("\0"sv, cipher_mode_type::ECB, ""_bs, padding_type::zero) | int8, "dae7dbb8804e1f42"sv, "\x8\x8\x8\x8\x8\x8\x8\x8"_bs);

    // wrong pkcs padding test
    CONV_EXCEPTION_TEST(rc2("\0"sv, cipher_mode_type::ECB, ""_bs, padding_type::pkcs) | int8, "\0\0\0\0\0\0\0\0"sv, "wrong padding");

    // half block to encode, padding none
    CONV_EXCEPTION_TEST(int8 | rc2("12345678"sv, cipher_mode_type::ECB, ""_bs, padding_type::none), "1234"sv, "Not enough input data");
    CONV_EXCEPTION_TEST(int8 | rc2("12345678"sv, cipher_mode_type::CBC, ""_bs, padding_type::none), "1234"sv, "Not enough input data");
    CONV_EXCEPTION_TEST(int8 | rc2("12345678"sv, cipher_mode_type::PCBC, ""_bs, padding_type::none), "1234"sv, "Not enough input data");

    DATAFORGE_TEST(int8 | rc2("12345678"sv, cipher_mode_type::OFB, "12345678"_bs, padding_type::none) / int8 | base16l, "1234"sv, "5076f3a7"sv);
    DATAFORGE_TEST(int8 | rc2("12345678"sv, cipher_mode_type::CFB, "12345678"_bs, padding_type::none) / int8 | base16l, "1234"sv, "5076f3a7"sv);
    DATAFORGE_TEST(int8 | rc2("12345678"sv, cipher_mode_type::CTR, "12345678"_bs, padding_type::none) / int8 | base16l, "1234"sv, "5076f3a7"sv);

    // half block to decode, padding none
    DATAFORGE_TEST(base16l | int8 / rc2("12345678"sv, cipher_mode_type::OFB, "12345678"_bs, padding_type::none) | int8, "5076f3a7"sv, "1234"sv);
    DATAFORGE_TEST(base16l | int8 / rc2("12345678"sv, cipher_mode_type::CFB, "12345678"_bs, padding_type::none) | int8, "5076f3a7"sv, "1234"sv);
    DATAFORGE_TEST(base16l | int8 / rc2("12345678"sv, cipher_mode_type::CTR, "12345678"_bs, padding_type::none) | int8, "5076f3a7"sv, "1234"sv);

    // one and half block, none padding
    DATAFORGE_TEST(int8 | rc2("12345678"sv, cipher_mode_type::ECB, "12345678"_bs, padding_type::none) / int8 | base16l, "123412345678"sv, "9434378879e1fade3f9b15a3"sv);
    DATAFORGE_TEST(base16l | int8 / rc2("12345678"sv, cipher_mode_type::ECB, "12345678"_bs, padding_type::none) | int8, "9434378879e1fade3f9b15a3"sv, "123412345678"sv);
    DATAFORGE_TEST(int8 | rc2("12345678"sv, cipher_mode_type::CBC, "12345678"_bs, padding_type::none) / int8 | base16l, "123412345678"sv, "d0270ed44d40d1d39ba78834"sv);
    DATAFORGE_TEST(base16l | int8 / rc2("12345678"sv, cipher_mode_type::CBC, "12345678"_bs, padding_type::none) | int8, "d0270ed44d40d1d39ba78834"sv, "123412345678"sv);
    //DATAFORGE_TEST(int8 | rc2("12345678"sv, cipher_mode_type::PCBC, "12345678"_bs, padding_type::none) / int8 | base16l, "123412345678"sv, "8e585f1ee15e67489ba78834"sv);
    //DATAFORGE_TEST(base16l | int8 / rc2("12345678"sv, cipher_mode_type::PCBC, "12345678"_bs, padding_type::none) | int8, "8e585f1ee15e67489ba78834"sv, "123412345678"sv);

    DATAFORGE_TEST(int8 | rc2("12345678"sv, cipher_mode_type::OFB, "12345678"_bs, padding_type::none) / int8 | base16l, "123412345678"sv, "5076f3a7e1b2045a23eed042"sv);
    DATAFORGE_TEST(base16l | int8 / rc2("12345678"sv, cipher_mode_type::OFB, "12345678"_bs, padding_type::none) | int8, "5076f3a7e1b2045a23eed042"sv, "123412345678"sv);
    DATAFORGE_TEST(int8 | rc2("12345678"sv, cipher_mode_type::CFB, "12345678"_bs, padding_type::none) / int8 | base16l, "123412345678"sv, "5076f3a7e1b2045a662938a3"sv);
    DATAFORGE_TEST(base16l | int8 / rc2("12345678"sv, cipher_mode_type::CFB, "12345678"_bs, padding_type::none) | int8, "5076f3a7e1b2045a662938a3"sv, "123412345678"sv);
    DATAFORGE_TEST(int8 | rc2("12345678"sv, cipher_mode_type::CTR, "12345678"_bs, padding_type::none) / int8 | base16l, "123412345678"sv, "5076f3a7e1b2045ab458345d"sv);
    DATAFORGE_TEST(base16l | int8 / rc2("12345678"sv, cipher_mode_type::CTR, "12345678"_bs, padding_type::none) | int8, "5076f3a7e1b2045ab458345d"sv, "123412345678"sv);

    //DATAFORGE_TEST(int8 | rc2("12345678"sv, cipher_mode_type::ECB, ""_bs, padding_type::none) / int8 | base16l, "1234"sv, "dae7dbb8804e1f42"sv);

    // standard
    auto example0 = "The quick brown fox jumps over the lazy dog....."sv;
    auto result0 = "1504be48efdec0bef425685c1f4f628a089e6920f6a2d779ee38c7fc2a901698622ddb42fe9a729575359e3dd3475c3f5959a55150ef79bd"sv;
    DATAFORGE_TEST(int8 | rc2("12345678"sv, cipher_mode_type::ECB, ""_bs, padding_type::pkcs) / int8 | base16l, example0, result0);
    DATAFORGE_TEST(base16l | int8 / rc2("12345678"sv, cipher_mode_type::ECB, ""_bs, padding_type::pkcs) | int8, result0, example0);

    auto example1 = "The quick brown fox jumps over the lazy dog."sv;
    auto result1 = "1504be48efdec0bef425685c1f4f628a089e6920f6a2d779ee38c7fc2a901698622ddb42fe9a72950d0e3ce4aa58106e"sv;
    DATAFORGE_TEST(int8 | rc2("12345678"sv, cipher_mode_type::ECB, ""_bs, padding_type::pkcs) / int8 | base16l, example1, result1);
    DATAFORGE_TEST(base16l | int8 / rc2("12345678"sv, cipher_mode_type::ECB, ""_bs, padding_type::pkcs) | int8, result1, example1);

    auto result1_0 = "1504be48efdec0bef425685c1f4f628a089e6920f6a2d779ee38c7fc2a9016986a5960cace43dde4622ddb42"sv;
    DATAFORGE_TEST(int8 | rc2("12345678"sv, cipher_mode_type::ECB, ""_bs, padding_type::none) / int8 | base16l, example1, result1_0);
    DATAFORGE_TEST(base16l | int8 / rc2("12345678"sv, cipher_mode_type::ECB, ""_bs, padding_type::none) | int8, result1_0, example1);
#endif
}

void blowfish_test()
{
    auto example0 = "The quick brown fox jumps over the lazy dog."sv;
    auto padded0_example0 = "The quick brown fox jumps over the lazy dog.\x0\x0\x0\x0"sv;

    DATAFORGE_TEST(int8 | blowfish_qrk(false, ""_bs, cipher_mode_type::ECB, ""_bs, padding_type::pkcs) / int8 | base16l, example0, "54859a6a7ed1951f06cbe2b040784c707b4d8aae12594e5c100ab3755b5958c7606afd3395f65249f783c66c1b2d30cf"sv);
    DATAFORGE_TEST(base16l | int8 / blowfish_qrk(false, ""_bs, cipher_mode_type::ECB, ""_bs, padding_type::pkcs) | int8, "54859a6a7ed1951f06cbe2b040784c707b4d8aae12594e5c100ab3755b5958c7606afd3395f65249f783c66c1b2d30cf"sv, example0);

    std::array<unsigned char, 8> key64 = {
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08
    };

    DATAFORGE_TEST(int8 | blowfish(true, key64) / int8 | base16u, example0, "22BBA7DED59E0D7588C2C9FE1BFB5C477DFD22948491303545F4A66D58F4F84CA9E68A5AB44CB44F9821668D74D9B362"sv);
    DATAFORGE_TEST(base16u | int8 / blowfish(true, key64) | int8, "22BBA7DED59E0D7588C2C9FE1BFB5C477DFD22948491303545F4A66D58F4F84CA9E68A5AB44CB44F9821668D74D9B362"sv, padded0_example0);
    
    DATAFORGE_TEST(int8 | blowfish(false, key64) / int8 | base16u, example0, "EB69EC828DC72E4CF298A158B067719D5F7F0729BAEC1DDD1D0317860506582C8FB720D36E2890481646C1AF9A36AAC1"sv);
    DATAFORGE_TEST(base16u | int8 / blowfish(false, key64) | int8, "EB69EC828DC72E4CF298A158B067719D5F7F0729BAEC1DDD1D0317860506582C8FB720D36E2890481646C1AF9A36AAC1"sv, padded0_example0);
    
    std::array<unsigned char, 8> iv = {
        0xe3, 0x8b, 0xfb, 0x0c, 0xd0, 0xb9, 0x30, 0xcb
    };

    DATAFORGE_TEST(int8 | blowfish(true, key64, cipher_mode_type::CBC, iv) / int8 | base16u, example0, "9137A028FFFE9BF102DADDF75895A2A038DD6F7F8CF0FB4E0AD172ADE383DEAB46748AD94681CF3D67A823860A455993"sv);
    DATAFORGE_TEST(base16u | int8 / blowfish(true, key64, cipher_mode_type::CBC, iv) | int8, "9137A028FFFE9BF102DADDF75895A2A038DD6F7F8CF0FB4E0AD172ADE383DEAB46748AD94681CF3D67A823860A455993"sv, padded0_example0);
    
    DATAFORGE_TEST(int8 | blowfish(false, key64, cipher_mode_type::CBC, iv) / int8 | base16u, example0, "D8DD92D65BEF17EFA9890B00CD49027A5D396924483DE77D887C4416B4B4F01C5F78D7C954458B7A7C2F8360814D1372"sv);
    DATAFORGE_TEST(base16u | int8 / blowfish(false, key64, cipher_mode_type::CBC, iv) | int8, "D8DD92D65BEF17EFA9890B00CD49027A5D396924483DE77D887C4416B4B4F01C5F78D7C954458B7A7C2F8360814D1372"sv, padded0_example0);
}

void rc5_test()
{
   auto example5 = "The unknown message is: The RC5-32/12/5-test contest's plaintext"sv;
    std::array<unsigned char, 5> key40 = { 0x27, 0xd8, 0x6d, 0xd2, 0x43 };
    std::array<unsigned char, 8> iv5 = { 0xf6, 0x75, 0x17, 0x1a, 0x59, 0xb7, 0xea, 0xd0 };
    
    unsigned char rc5_32_12_5_cipher[] = {
        0xb4, 0x0a, 0x53, 0x88, 0xb1, 0x38, 0x82, 0xad, 0x93, 0x0d, 0xa8, 0xb6, 0x1e, 0x51, 0xa3, 0xb1,
        0xff, 0xae, 0xe1, 0xd8, 0x14, 0xa5, 0xfa, 0x15, 0x40, 0x0b, 0x66, 0x3d, 0x58, 0x13, 0x8a, 0x33,
        0x19, 0x60, 0x3c, 0x85, 0x10, 0xc7, 0xb0, 0xd4, 0x87, 0x91, 0x8e, 0x32, 0xf8, 0x34, 0x77, 0x5b,
        0x20, 0x65, 0xe9, 0x74, 0x33, 0xb6, 0xea, 0xda, 0x54, 0x8a, 0xd9, 0xd7, 0xf7, 0x08, 0xf6, 0x45,
        0xc2, 0x33, 0xce, 0x8a, 0x83, 0xb2, 0x76, 0xe0
    };
    std::span r5{ rc5_32_12_5_cipher, sizeof(rc5_32_12_5_cipher) };
    DATAFORGE_TEST(int8 | rc5_qrk<32>(12, key40, cipher_mode_type::CBC, iv5, padding_type::pkcs) / int8, example5, r5);
    DATAFORGE_TEST(rc5_qrk<32>(12, key40, cipher_mode_type::CBC, iv5, padding_type::pkcs) | int8, r5, example5);

    const std::string example6 = "The unknown message is: The RC5-32/12/6-test contest's plaintext";
    std::array<unsigned char, 6> key48 = { 0x28, 0x26, 0x04, 0x78, 0x06, 0x51 };
    std::array<unsigned char, 8> iv6 = { 0x23, 0x8c, 0x3c, 0xc9, 0xb0, 0xfd, 0x9f, 0x9e };
    
    unsigned char rc5_32_12_6_cipher[] = {
        0xbf, 0x88, 0x86, 0xd2, 0xa9, 0x50, 0x84, 0x1c, 0xb8, 0x83, 0xf3, 0xd4, 0xcf, 0xd9, 0x55, 0x1f,
        0x98, 0xab, 0xd2, 0xe6, 0xbf, 0x40, 0xd4, 0x92, 0x91, 0x85, 0x2f, 0x28, 0xd0, 0x89, 0xfb, 0xb4,
        0xf0, 0xf9, 0xc3, 0x27, 0xa6, 0xc5, 0xaa, 0xa2, 0xdf, 0x4f, 0x36, 0x3f, 0x17, 0xfb, 0xcf, 0x1e,
        0xfc, 0x6e, 0x65, 0x85, 0x30, 0xf8, 0x5e, 0x02, 0x00, 0x58, 0x31, 0xb1, 0xe0, 0x67, 0x2e, 0x49,
        0x50, 0xcb, 0xea, 0x3c, 0x95, 0x1d, 0x46, 0x31
    };
    std::span r6{ rc5_32_12_6_cipher, sizeof(rc5_32_12_6_cipher) };
    DATAFORGE_TEST(int8 | rc5_qrk<32>(12, key48, cipher_mode_type::CBC, iv6, padding_type::pkcs) / int8, example6, r6);
    DATAFORGE_TEST(rc5_qrk<32>(12, key48, cipher_mode_type::CBC, iv6, padding_type::pkcs) | int8, r6, example6);

    const std::string example7 = "The unknown message is: The RC5-32/12/7-test contest's plaintext";
    unsigned char key56[] = { 0x14, 0x11, 0xb3, 0x5a, 0x9a, 0x98, 0xda };
    unsigned char iv7[] = { 0xfb, 0xb2, 0xe9, 0xe4, 0x12, 0xd0, 0xec, 0xbc };
    
    unsigned char rc5_32_12_7_cipher[] = {
        0x39, 0xde, 0x1b, 0x56, 0x3f, 0x1d, 0x5c, 0x25, 0xe7, 0xe8, 0xce, 0xbb, 0xe7, 0x2a, 0xec, 0x22,
        0x6c, 0xb1, 0x90, 0x34, 0xc1, 0xef, 0x0f, 0xd3, 0x84, 0x77, 0xd9, 0x6d, 0x52, 0xd9, 0x34, 0x50,
        0xf8, 0x08, 0xe8, 0xb2, 0xf5, 0x6a, 0xdc, 0xcb, 0xe5, 0xdf, 0x16, 0x01, 0xe2, 0xc0, 0x0a, 0x25,
        0x23, 0xdf, 0x22, 0x67, 0xd6, 0x60, 0x93, 0x4a, 0x39, 0x68, 0xc1, 0x42, 0x6c, 0x69, 0x73, 0x2f,
        0x3b, 0x4a, 0x4e, 0x25, 0x35, 0xc2, 0xce, 0xc9
    };
    std::span r7{ rc5_32_12_7_cipher, sizeof(rc5_32_12_7_cipher) };
    DATAFORGE_TEST(int8 | rc5_qrk<32>(12, key56, cipher_mode_type::CBC, iv7, padding_type::pkcs) / int8, example7, r7);
    DATAFORGE_TEST(rc5_qrk<32>(12, key56, cipher_mode_type::CBC, iv7, padding_type::pkcs) | int8, r7, example7);

    const std::string example8 = "The unknown message is: The RC5-32/12/8-test contest's plaintext";
    unsigned char key64[] = { 0x82, 0xe5, 0x1b, 0x9f, 0x9c, 0xc7, 0x18, 0xf9 };
    unsigned char iv8[] = { 0xd9, 0xa5, 0x39, 0xf8, 0xc1, 0x78, 0x1f, 0xc4 };
    
    unsigned char rc5_32_12_8_cipher[] = {
        0x41, 0xe0, 0x4b, 0xb7, 0x29, 0xef, 0x6d, 0x49, 0xb9, 0x85, 0x72, 0x64, 0x52, 0xfe, 0x90, 0x11,
        0xb0, 0xbf, 0xa4, 0xb2, 0x5b, 0xae, 0x2a, 0x48, 0x0c, 0xa4, 0x81, 0x7a, 0xe8, 0x09, 0x0f, 0xba,
        0x5a, 0x13, 0x41, 0xe0, 0xbc, 0xc3, 0x8a, 0xe8, 0x16, 0x87, 0x4e, 0xad, 0xc6, 0xdf, 0x53, 0x87,
        0xd2, 0x37, 0x4a, 0x82, 0x14, 0x65, 0xcc, 0xb8, 0x2c, 0x92, 0x92, 0xd1, 0x28, 0xf3, 0xba, 0xef,
        0x10, 0x19, 0x2c, 0x0f, 0x39, 0xc7, 0xa7, 0x6d
    };
    std::span r8{ rc5_32_12_8_cipher, sizeof(rc5_32_12_8_cipher) };
    DATAFORGE_TEST(int8 | rc5_qrk<32>(12, key64, cipher_mode_type::CBC, iv8, padding_type::pkcs) / int8, example8, r8);
    DATAFORGE_TEST(rc5_qrk<32>(12, key64, cipher_mode_type::CBC, iv8, padding_type::pkcs) | int8, r8, example8);

    const std::string example9 = "The unknown message is: The RC5-32/12/9-test contest's plaintext";
    unsigned char key72[] = { 0xc9, 0x0c, 0x03, 0x53, 0xc0, 0xd4, 0xe1, 0xfe, 0x85 };
    unsigned char iv9[] = { 0x07, 0xce, 0x59, 0x1f, 0x86, 0x14, 0x9a, 0x41 };
    
    unsigned char rc5_32_12_9_cipher[] = {
        0x5a, 0x28, 0x2d, 0x56, 0x2a, 0x85, 0xb7, 0x2f, 0xef, 0xae, 0x30, 0xba, 0x93, 0x54, 0xda, 0x15,
        0xac, 0xba, 0x79, 0x1a, 0xa1, 0xcb, 0x0e, 0x85, 0x9a, 0xc3, 0x31, 0xa5, 0x36, 0x19, 0x85, 0xe3,
        0x77, 0xdf, 0xdd, 0x07, 0x34, 0x3b, 0xfa, 0xed, 0x84, 0x84, 0x41, 0x90, 0x9d, 0x7b, 0x6f, 0x17,
        0x2d, 0x51, 0xea, 0xb2, 0x1c, 0x5e, 0x45, 0x1c, 0xe9, 0x6a, 0x34, 0xde, 0xa5, 0xf5, 0xb9, 0x56,
        0x22, 0x16, 0xe2, 0x60, 0x15, 0xe1, 0x7e, 0xb2
    };
    std::span r9{ rc5_32_12_9_cipher, sizeof(rc5_32_12_9_cipher) };
    DATAFORGE_TEST(int8 | rc5_qrk<32>(12, key72, cipher_mode_type::CBC, iv9, padding_type::pkcs) / int8, example9, r9);
    DATAFORGE_TEST(rc5_qrk<32>(12, key72, cipher_mode_type::CBC, iv9, padding_type::pkcs) | int8, r9, example9);

    const std::string example10 = "The unknown message is: The RC5-32/12/10-test contest's plaintext";
    unsigned char key80[] = { 0xa4, 0xac, 0x9b, 0xaf, 0xac, 0xb1, 0x27, 0x5f, 0xb9, 0x6f };
    unsigned char iv10[] = { 0x31, 0xef, 0x08, 0x46, 0xe1, 0x43, 0xdd, 0xa7 };
    
    unsigned char rc5_32_12_10_cipher[] = {
        0x4d, 0xf8, 0x76, 0xd7, 0xe6, 0x49, 0x1a, 0xc7, 0xd6, 0x05, 0xe9, 0x37, 0xb5, 0xc2, 0x13, 0xb9,
        0x29, 0x6f, 0x6c, 0xc1, 0x20, 0x18, 0x57, 0x97, 0x6a, 0x37, 0xf1, 0x96, 0x63, 0xb0, 0x7a, 0x7d,
        0x4f, 0x69, 0x96, 0x97, 0x9a, 0xa9, 0x6d, 0x62, 0x2e, 0xd2, 0xca, 0x83, 0x07, 0x74, 0x43, 0xfc,
        0xbe, 0x23, 0x4e, 0x6d, 0xcf, 0x2f, 0x93, 0x06, 0xa3, 0x26, 0x67, 0xaa, 0x61, 0x0c, 0xd8, 0x1d,
        0x60, 0xca, 0xe8, 0xf5, 0xb1, 0xd9, 0x74, 0x49
    };
    std::span r10{ rc5_32_12_10_cipher, sizeof(rc5_32_12_10_cipher) };
    DATAFORGE_TEST(int8 | rc5_qrk<32>(12, key80, cipher_mode_type::CBC, iv10, padding_type::pkcs) / int8, example10, r10);
    DATAFORGE_TEST(rc5_qrk<32>(12, key80, cipher_mode_type::CBC, iv10, padding_type::pkcs) | int8, r10, example10);

    const std::string example11 = "The unknown message is: The RC5-32/12/11-test contest's plaintext";
    unsigned char key88[] = { 0x65, 0x82, 0x8d, 0xe0, 0x89, 0x1d, 0x6a, 0x88, 0xbe, 0xc9, 0xcd };
    unsigned char iv11[] = { 0x09, 0xfb, 0x2f, 0x69, 0x87, 0xb2, 0xf2, 0xfd };
    
    unsigned char rc5_32_12_11_cipher[] = {
        0x76, 0x85, 0x6d, 0xdd, 0x78, 0x66, 0x9a, 0x9a, 0xa2, 0x57, 0xb5, 0x3c, 0xf9, 0x65, 0x7a, 0x44,
        0x2a, 0x2c, 0xf4, 0x8b, 0x8e, 0xd8, 0x7a, 0x68, 0x36, 0xc2, 0xcb, 0x6f, 0xed, 0x11, 0x65, 0x01,
        0xd9, 0x3e, 0x3a, 0xcc, 0xdb, 0x29, 0xaa, 0xd2, 0x82, 0x5a, 0xa1, 0x9a, 0x9b, 0xb4, 0xdf, 0x79,
        0xe5, 0xa1, 0x35, 0xd7, 0xd5, 0x62, 0x3e, 0x59, 0x4e, 0xb8, 0xb1, 0x1e, 0x56, 0xe0, 0xfd, 0xa0,
        0x1a, 0x0a, 0xd6, 0xc5, 0x1f, 0x6c, 0xdc, 0x62
    };
    std::span r11{ rc5_32_12_11_cipher, sizeof(rc5_32_12_11_cipher) };
    DATAFORGE_TEST(int8 | rc5_qrk<32>(12, key88, cipher_mode_type::CBC, iv11, padding_type::pkcs) / int8, example11, r11);
    DATAFORGE_TEST(rc5_qrk<32>(12, key88, cipher_mode_type::CBC, iv11, padding_type::pkcs) | int8, r11, example11);

    const std::string example12 = "The unknown message is: The RC5-32/12/12-test contest's plaintext";
    unsigned char key96[] = { 0x67, 0x40, 0x23, 0x1b, 0x6d, 0x1a, 0x7e, 0x0c, 0x92, 0x96, 0x05, 0xc2 };
    unsigned char iv12[] = { 0xf0, 0xed, 0xe8, 0x46, 0x43, 0x48, 0xbd, 0x62 };
    
    unsigned char rc5_32_12_12_cipher[] = {
        0xae, 0x0e, 0xe8, 0x11, 0xdf, 0xfd, 0xc8, 0xd2, 0x06, 0xe9, 0x2e, 0xb4, 0xda, 0x75, 0x04, 0xfc,
        0x33, 0x17, 0x47, 0x91, 0x98, 0x50, 0x0f, 0xf5, 0x2e, 0x70, 0x5b, 0xf7, 0x38, 0x8b, 0x24, 0x53,
        0x34, 0x86, 0x40, 0x95, 0x44, 0x46, 0xd5, 0x0a, 0x67, 0x1a, 0x2b, 0xc0, 0x2f, 0x84, 0xdf, 0x92,
        0x64, 0x74, 0x8e, 0xda, 0x1a, 0x4b, 0xa6, 0xe3, 0x1a, 0xc8, 0x67, 0xd3, 0x52, 0x58, 0xa4, 0xb7,
        0x54, 0x7f, 0xc4, 0x83, 0xbf, 0xad, 0x1f, 0xfe
    };
    std::span r12{ rc5_32_12_12_cipher, sizeof(rc5_32_12_12_cipher) };
    DATAFORGE_TEST(int8 | rc5_qrk<32>(12, key96, cipher_mode_type::CBC, iv12, padding_type::pkcs) / int8, example12, r12);
    DATAFORGE_TEST(rc5_qrk<32>(12, key96, cipher_mode_type::CBC, iv12, padding_type::pkcs) | int8, r12, example12);

    const std::string example13 = "The unknown message is: The RC5-32/12/13-test contest's plaintext";
    unsigned char key104[] = { 0x32, 0x32, 0xd5, 0x0c, 0xc6, 0x46, 0x8b, 0xf4, 0x3e, 0xb9, 0xcb, 0xba, 0x82 };
    unsigned char iv13[] = { 0xdb, 0xce, 0x3b, 0x13, 0xf0, 0x81, 0xaf, 0x9e };
    
    unsigned char rc5_32_12_13_cipher[] = {
        0x50, 0x63, 0x53, 0x2e, 0xdc, 0xb0, 0x5a, 0xc4, 0xf6, 0xe0, 0x13, 0x7e, 0xbb, 0x0b, 0xf1, 0xe4,
        0x9b, 0x0c, 0x2b, 0xed, 0xc3, 0xc1, 0xf8, 0x34, 0x6a, 0x09, 0x63, 0xad, 0xca, 0x8f, 0xa3, 0x9b,
        0x30, 0xec, 0xfc, 0xba, 0x21, 0x63, 0x5d, 0xd8, 0xdf, 0x37, 0xa0, 0xbc, 0x7c, 0x24, 0xd6, 0xb0,
        0xea, 0xe1, 0x05, 0x04, 0x56, 0xce, 0x35, 0x6b, 0x4f, 0xb7, 0xa7, 0x23, 0x08, 0xd1, 0xa3, 0x5b,
        0xf3, 0x3d, 0x7f, 0x9a, 0x57, 0x96, 0xb4, 0x50
    };
    std::span r13{ rc5_32_12_13_cipher, sizeof(rc5_32_12_13_cipher) };
    DATAFORGE_TEST(int8 | rc5_qrk<32>(12, key104, cipher_mode_type::CBC, iv13, padding_type::pkcs) / int8, example13, r13);
    DATAFORGE_TEST(rc5_qrk<32>(12, key104, cipher_mode_type::CBC, iv13, padding_type::pkcs) | int8, r13, example13);

    const std::string example14 = "The unknown message is: The RC5-32/12/14-test contest's plaintext";
    unsigned char key112[] = { 0xb5, 0x6e, 0x61, 0x11, 0x16, 0x02, 0xc4, 0x46, 0xfd, 0x45, 0x2b, 0xa8, 0x15, 0x9c };
    unsigned char iv14[] = { 0x64, 0xc0, 0xb2, 0xff, 0x53, 0x23, 0x51, 0xb3 };
    
    unsigned char rc5_32_12_14_cipher[] = {
        0xdf, 0x0b, 0x2e, 0x7a, 0x13, 0x29, 0x63, 0x2b, 0xd6, 0x81, 0xef, 0xf8, 0x64, 0x76, 0x58, 0x64,
        0xaa, 0x48, 0xac, 0x91, 0xf8, 0xbd, 0x9c, 0xf8, 0xea, 0xb8, 0x2c, 0xe6, 0xc3, 0xfb, 0xac, 0x54,
        0x88, 0x2e, 0xd1, 0xa1, 0x22, 0xd8, 0x1b, 0x0e, 0x5e, 0xd3, 0x5b, 0x0f, 0x07, 0x3d, 0x17, 0xfc,
        0xd2, 0xe5, 0xf9, 0x37, 0x35, 0xaf, 0xfc, 0xae, 0x00, 0x09, 0x19, 0x29, 0x7f, 0x3b, 0xf1, 0x5f,
        0x5d, 0xf3, 0xa2, 0x8d, 0x9e, 0xf9, 0x9d, 0x4f
    };
    std::span r14{ rc5_32_12_14_cipher, sizeof(rc5_32_12_14_cipher) };
    DATAFORGE_TEST(int8 | rc5_qrk<32>(12, key112, cipher_mode_type::CBC, iv14, padding_type::pkcs) / int8, example14, r14);
    DATAFORGE_TEST(rc5_qrk<32>(12, key112, cipher_mode_type::CBC, iv14, padding_type::pkcs) | int8, r14, example14);

    const std::string example15 = "The unknown message is: The RC5-32/12/15-test contest's plaintext";
    unsigned char key120[] = { 0x4f, 0x74, 0xb5, 0xf4, 0x4d, 0x24, 0x4e, 0xce, 0xb4, 0x24, 0xa8, 0x31, 0x5e, 0xc7, 0x0f };
    unsigned char iv15[] = { 0xfa, 0xc9, 0x86, 0xa0, 0x90, 0x48, 0x30, 0xa2 };
    
    unsigned char rc5_32_12_15_cipher[] = {
        0x8e, 0xd7, 0x83, 0xd4, 0x97, 0x00, 0x67, 0x0b, 0x98, 0xac, 0x58, 0x18, 0xc1, 0xdb, 0x75, 0xbf,
        0xe0, 0x3c, 0x0a, 0x6e, 0x1c, 0x5b, 0xcc, 0xb9, 0xa5, 0xa9, 0x07, 0xbc, 0xdf, 0xc6, 0xf9, 0x6a,
        0x80, 0x1f, 0x3c, 0x98, 0x78, 0x21, 0x6f, 0xe3, 0x0d, 0x2e, 0x9b, 0x8d, 0xb3, 0x9c, 0x85, 0x2a,
        0x97, 0x03, 0x61, 0x30, 0x2b, 0xce, 0xbb, 0x55, 0xce, 0x19, 0x62, 0x7f, 0xd9, 0x69, 0xb5, 0x55,
        0x5e, 0xb4, 0x63, 0xde, 0xd7, 0xf8, 0x1e, 0xa3
    };
    std::span r15{ rc5_32_12_15_cipher, sizeof(rc5_32_12_15_cipher) };
    DATAFORGE_TEST(int8 | rc5_qrk<32>(12, key120, cipher_mode_type::CBC, iv15, padding_type::pkcs) / int8, example15, r15);
    DATAFORGE_TEST(rc5_qrk<32>(12, key120, cipher_mode_type::CBC, iv15, padding_type::pkcs) | int8, r15, example15);

    const std::string example16 = "The unknown message is: The RC5-32/12/16-test contest's plaintext";
    unsigned char key128[] = { 0xb1, 0x6c, 0x2a, 0xb9, 0x74, 0xfb, 0x5e, 0x48, 0x7f, 0x8a, 0x65, 0xd7, 0xf9, 0xe4, 0x0c, 0x62 };
    unsigned char iv16[] = { 0x0b, 0x3c, 0x9d, 0x50, 0xfd, 0x06, 0xf9, 0xf1 };
    
    unsigned char rc5_32_12_16_cipher[] = {
        0xde, 0x4e, 0xae, 0xe9, 0x6c, 0xf5, 0x85, 0xc2, 0x36, 0xff, 0x6f, 0xb6, 0x9c, 0x50, 0xda, 0xd5,
        0x6a, 0x57, 0xfe, 0xb6, 0xd2, 0x41, 0x28, 0x60, 0x73, 0x04, 0x89, 0xca, 0x36, 0xc8, 0x4f, 0x7c,
        0xaa, 0xb0, 0x35, 0x3c, 0x63, 0xd0, 0xcb, 0xe0, 0xc4, 0xe3, 0x0d, 0x79, 0x77, 0xe9, 0xc6, 0x48,
        0x7f, 0x13, 0xa0, 0xda, 0x11, 0xee, 0x38, 0xb9, 0x97, 0x2e, 0xa5, 0x3d, 0x3b, 0x48, 0x4f, 0x3e,
        0x9a, 0x93, 0x37, 0x18, 0x87, 0x7c, 0x37, 0xac
    };
    std::span r16{ rc5_32_12_16_cipher, sizeof(rc5_32_12_16_cipher) };
    DATAFORGE_TEST(int8 | rc5_qrk<32>(12, key128, cipher_mode_type::CBC, iv16, padding_type::pkcs) / int8, example16, r16);
    DATAFORGE_TEST(rc5_qrk<32>(12, key128, cipher_mode_type::CBC, iv16, padding_type::pkcs) | int8, r16, example16);

    const std::string example8b = "The unknown message is: Some things are better left unread.";
    unsigned char key64b[] = { 0x63, 0xDE, 0x7D, 0xC1, 0x54, 0xF4, 0xD0, 0x39 };
    unsigned char iv8b[] = { 0x79, 0xce, 0xd5, 0xd5, 0x50, 0x75, 0xea, 0xfc };
    
    unsigned char rc5_32_12_8_cipher_b[] = {
        0xbf, 0x55, 0x01, 0x55, 0xdc, 0x26, 0xf2, 0x4b, 0x26, 0xe4, 0x85, 0x4d, 0xf9, 0x0a, 0xd6, 0x79,
        0x66, 0x93, 0xab, 0x92, 0x3c, 0x72, 0xf1, 0x37, 0xc8, 0xb7, 0x0d, 0x1f, 0x60, 0x11, 0x0c, 0x92,
        0xae, 0x2e, 0xcd, 0xfd, 0x70, 0xd3, 0xfd, 0x17, 0xdf, 0xb0, 0x42, 0x12, 0xb9, 0x7d, 0xcf, 0x22,
        0x18, 0x6b, 0xa7, 0x15, 0xce, 0x2c, 0x84, 0xbf, 0xce, 0x0d, 0xd0, 0x4d, 0x00, 0x6b, 0xe1, 0x46
    };
    std::span r8b{ rc5_32_12_8_cipher_b, sizeof(rc5_32_12_8_cipher_b) };
    DATAFORGE_TEST(int8 | rc5_qrk<32>(12, key64b, cipher_mode_type::CBC, iv8b, padding_type::pkcs) / int8, example8b, r8b);
    DATAFORGE_TEST(rc5_qrk<32>(12, key64b, cipher_mode_type::CBC, iv8b, padding_type::pkcs) | int8, r8b, example8b);

    ////
    unsigned char iv_16[] = { 0x79, 0xce, 0xd5, 0xd5, 0x50, 0x75, 0xea, 0xfc, 0x79, 0xce, 0xd5, 0xd5, 0x50, 0x75, 0xea, 0xfc };
    auto result64 = "E62A4E34DB09C8B3E3ABE5BC2518BA779B66ED6C6DEF27880D5CBD26A6B9CC1270135A4A3F7FB257A6356D5A1149723534D9F470FD77F5D9CD22168488DD3AF8"sv;
    DATAFORGE_TEST(int8 | rc5_qrk<64>(18, key64b, cipher_mode_type::CBC, iv_16, padding_type::pkcs) / int8 | base16u, example8b, result64);
    DATAFORGE_TEST(base16u | int8 / rc5_qrk<64>(18, key64b, cipher_mode_type::CBC, iv_16, padding_type::pkcs) | int8, result64, example8b);

    ////
    //const std::string example8b = "The unknown message is: Some things are better left unread.";
    //unsigned char key64b[] = { 0x63, 0xDE, 0x7D, 0xC1, 0x54, 0xF4, 0xD0, 0x39 };
    unsigned char iv_4[] = { 0x79, 0xce, 0xd5, 0xd5 };
    auto result16 = "7EDEE5506CC0938449E20B90414F5F853CEDE45F753F0985E55858F79E392DC7C5E685487419250684D5650ADE59AB8A8BD7F321E2BA4FC3A6687532"sv;
    DATAFORGE_TEST(int8 | rc5_qrk<16>(18, key64b, cipher_mode_type::CBC, iv_4, padding_type::pkcs) / int8 | base16u, example8b, result16);
    DATAFORGE_TEST(base16u | int8 / rc5_qrk<16>(18, key64b, cipher_mode_type::CBC, iv_4, padding_type::pkcs) | int8, result16, example8b);

    // keys of up to 255 bytes: the longest have more than 32 words (checked with an implementation of the paper)
    std::vector<uint8_t> long_key(255), long_block(16);
    for (size_t i = 0; i < long_key.size(); ++i) long_key[i] = static_cast<uint8_t>(i * 7 + 1);
    for (size_t i = 0; i < long_block.size(); ++i) long_block[i] = static_cast<uint8_t>(i);
    DATAFORGE_TEST(int8 | rc5_qrk<32>(12, std::span{ long_key }.first(200)) / int8 | base16l, std::span{ long_block }.first(8), "0f5e8c06734decd4"sv);
    DATAFORGE_TEST(base16l | int8 / rc5_qrk<32>(12, std::span{ long_key }.first(200)) | int8, "0f5e8c06734decd4"sv, std::span{ long_block }.first(8));
    DATAFORGE_TEST(int8 | rc5_qrk<32>(12, std::span{ long_key }.first(255)) / int8 | base16l, std::span{ long_block }.first(8), "c241ed16d83d6b2e"sv);
    DATAFORGE_TEST(base16l | int8 / rc5_qrk<32>(12, std::span{ long_key }.first(255)) | int8, "c241ed16d83d6b2e"sv, std::span{ long_block }.first(8));
    DATAFORGE_TEST(int8 | rc5_qrk<16>(12, std::span{ long_key }.first(255)) / int8 | base16l, std::span{ long_block }.first(4), "c919805d"sv);
    DATAFORGE_TEST(base16l | int8 / rc5_qrk<16>(12, std::span{ long_key }.first(255)) | int8, "c919805d"sv, std::span{ long_block }.first(4));

    // words of 64 bits: draft-krovetz-rc6-rc5-vectors-00
    std::vector<uint8_t> seq(32);
    for (size_t i = 0; i < seq.size(); ++i) seq[i] = static_cast<uint8_t>(i);
    DATAFORGE_TEST(int8 | rc5_qrk<64>(24, std::span{ seq }.first(24)) / int8 | base16l, std::span{ seq }.first(16), "a46772820edbce0235abea32ae7178da"sv);
    DATAFORGE_TEST(base16l | int8 / rc5_qrk<64>(24, std::span{ seq }.first(24)) | int8, "a46772820edbce0235abea32ae7178da"sv, std::span{ seq }.first(16));
    DATAFORGE_TEST(int8 | rc5_qrk<64>(12, std::span{ long_key }) / int8 | base16l, std::span{ seq }.first(16), "832253bb378495f4ce05e4d462074370"sv);
    DATAFORGE_TEST(base16l | int8 / rc5_qrk<64>(12, std::span{ long_key }) | int8, "832253bb378495f4ce05e4d462074370"sv, std::span{ seq }.first(16));

    // an empty key is one zero word
    DATAFORGE_TEST(int8 | rc5_qrk<32>(12, std::span{ seq }.first(0)) / int8 | base16l, std::span{ seq }.first(8), "d786e226db66278e"sv);
    DATAFORGE_TEST(base16l | int8 / rc5_qrk<32>(12, std::span{ seq }.first(0)) | int8, "d786e226db66278e"sv, std::span{ seq }.first(8));
}

void rc6_test()
{
    std::array<unsigned char, 16> example0 = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    std::array<unsigned char, 16> key0 = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    DATAFORGE_TEST(int8 | rc6_qrk<32>(20, key0, cipher_mode_type::ECB, ""_bs, padding_type::zero) / int8 | base16l, example0, "8fc3a53656b1f778c129df4e9848a41e"sv);
    DATAFORGE_TEST(base16l | int8 / rc6_qrk<32>(20, key0, cipher_mode_type::ECB, ""_bs, padding_type::zero) | int8, "8fc3a53656b1f778c129df4e9848a41e"sv, example0);
    
    std::array<unsigned char, 16> example1 = { 0x02, 0x13, 0x24, 0x35, 0x46, 0x57, 0x68, 0x79, 0x8a, 0x9b, 0xac, 0xbd, 0xce, 0xdf, 0xe0, 0xf1 };
    std::array<unsigned char, 16> key1 = { 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x12, 0x23, 0x34, 0x45, 0x56, 0x67, 0x78 };
    DATAFORGE_TEST(int8 | rc6_qrk<32>(20, key1, cipher_mode_type::ECB, ""_bs, padding_type::zero) / int8 | base16l, example1, "524e192f4715c6231f51f6367ea43f18"sv);
    DATAFORGE_TEST(base16l | int8 / rc6_qrk<32>(20, key1, cipher_mode_type::ECB, ""_bs, padding_type::zero) | int8, "524e192f4715c6231f51f6367ea43f18"sv, example1);
    
    std::array<unsigned char, 16> example2 = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    std::array<unsigned char, 24> key2 = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    DATAFORGE_TEST(int8 | rc6_qrk<32>(20, key2, cipher_mode_type::ECB, ""_bs, padding_type::zero) / int8 | base16l, example2, "6cd61bcb190b30384e8a3f168690ae82"sv);
    DATAFORGE_TEST(base16l | int8 / rc6_qrk<32>(20, key2, cipher_mode_type::ECB, ""_bs, padding_type::zero) | int8, "6cd61bcb190b30384e8a3f168690ae82"sv, example2);

    std::array<unsigned char, 16> example3 = { 0x02, 0x13, 0x24, 0x35, 0x46, 0x57, 0x68, 0x79, 0x8a, 0x9b, 0xac, 0xbd, 0xce, 0xdf, 0xe0, 0xf1 };
    std::array<unsigned char, 24> key3 = { 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x12, 0x23, 0x34, 0x45, 0x56, 0x67, 0x78, 0x89, 0x9a, 0xab, 0xbc, 0xcd, 0xde, 0xef, 0xf0 };
    DATAFORGE_TEST(int8 | rc6_qrk<32>(20, key3, cipher_mode_type::ECB, ""_bs, padding_type::zero) / int8 | base16l, example3, "688329d019e505041e52e92af95291d4"sv);
    DATAFORGE_TEST(base16l | int8 / rc6_qrk<32>(20, key3, cipher_mode_type::ECB, ""_bs, padding_type::zero) | int8, "688329d019e505041e52e92af95291d4"sv, example3);

    std::array<unsigned char, 16> example4 = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    std::array<unsigned char, 32> key4 = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    DATAFORGE_TEST(int8 | rc6_qrk<32>(20, key4, cipher_mode_type::ECB, ""_bs, padding_type::zero) / int8 | base16l, example4, "8f5fbd0510d15fa893fa3fda6e857ec2"sv);
    DATAFORGE_TEST(base16l | int8 / rc6_qrk<32>(20, key4, cipher_mode_type::ECB, ""_bs, padding_type::zero) | int8, "8f5fbd0510d15fa893fa3fda6e857ec2"sv, example4);

    std::array<unsigned char, 16> example5 = { 0x02, 0x13, 0x24, 0x35, 0x46, 0x57, 0x68, 0x79, 0x8a, 0x9b, 0xac, 0xbd, 0xce, 0xdf, 0xe0, 0xf1 };
    std::array<unsigned char, 32> key5 = { 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x12, 0x23, 0x34, 0x45, 0x56, 0x67, 0x78, 0x89, 0x9a, 0xab, 0xbc, 0xcd, 0xde, 0xef, 0xf0, 0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe };
    DATAFORGE_TEST(int8 | rc6_qrk<32>(20, key5, cipher_mode_type::ECB, ""_bs, padding_type::zero) / int8 | base16l, example5, "c8241816f0d7e48920ad16a1674e5d48"sv);
    DATAFORGE_TEST(base16l | int8 / rc6_qrk<32>(20, key5, cipher_mode_type::ECB, ""_bs, padding_type::zero) | int8, "c8241816f0d7e48920ad16a1674e5d48"sv, example5);

    auto example6 = "The unknown message is: Some things are better left unread."sv;
    unsigned char key6[] = { 0x63, 0xDE, 0x7D, 0xC1, 0x54, 0xF4, 0xD0, 0x39 };
    unsigned char iv6[] = { 0x64, 0xc0, 0xb2, 0xff, 0x53, 0x23, 0x51, 0xb3 };
    auto r6 = "0140C2AB63EEF23CFA1E9DDE78807478E77C7BE781619C369D16E02EBCF3B8EB0B241A532303179483D8B2C78C285D90B071CFDEB6512665441BC1B35E72ADB4"sv;
    DATAFORGE_TEST(int8 | rc6_qrk<16>(20, key6, cipher_mode_type::CBC, iv6, padding_type::pkcs) / int8 | base16u, example6, r6);
    DATAFORGE_TEST(base16u | int8 / rc6_qrk<16>(20, key6, cipher_mode_type::CBC, iv6, padding_type::pkcs) | int8, r6, example6);

    auto r7 = "8C72796F0E8FB7805B5E6D0240E1377F69B88625712DBB8C889AA0B772A6085D4374373ED63D34338C9DD17C48094CFF9005336B01A1EA63598730481F99D0BF"sv;
    DATAFORGE_TEST(int8 | rc6_qrk<64>(20, key6, cipher_mode_type::CBC, iv6, padding_type::pkcs) / int8 | base16u, example6, r7);
    DATAFORGE_TEST(base16u | int8 / rc6_qrk<64>(20, key6, cipher_mode_type::CBC, iv6, padding_type::pkcs) | int8, r7, example6);

    // keys of up to 255 bytes: the longest have more than 32 words (checked with an implementation of the paper)
    std::vector<uint8_t> long_key(255), long_block(16);
    for (size_t i = 0; i < long_key.size(); ++i) long_key[i] = static_cast<uint8_t>(i * 7 + 1);
    for (size_t i = 0; i < long_block.size(); ++i) long_block[i] = static_cast<uint8_t>(i);
    DATAFORGE_TEST(int8 | rc6_qrk<32>(20, std::span{ long_key }.first(200)) / int8 | base16l, std::span{ long_block }.first(16), "fcec61e0c82e9f29cb0d51dda413d0d8"sv);
    DATAFORGE_TEST(base16l | int8 / rc6_qrk<32>(20, std::span{ long_key }.first(200)) | int8, "fcec61e0c82e9f29cb0d51dda413d0d8"sv, std::span{ long_block }.first(16));
    DATAFORGE_TEST(int8 | rc6_qrk<32>(20, std::span{ long_key }.first(255)) / int8 | base16l, std::span{ long_block }.first(16), "ca038372090d54d8e8aae472fc59d7b0"sv);
    DATAFORGE_TEST(base16l | int8 / rc6_qrk<32>(20, std::span{ long_key }.first(255)) | int8, "ca038372090d54d8e8aae472fc59d7b0"sv, std::span{ long_block }.first(16));
    DATAFORGE_TEST(int8 | rc6_qrk<16>(20, std::span{ long_key }.first(255)) / int8 | base16l, std::span{ long_block }.first(8), "52ce5bfaf57614c3"sv);
    DATAFORGE_TEST(base16l | int8 / rc6_qrk<16>(20, std::span{ long_key }.first(255)) | int8, "52ce5bfaf57614c3"sv, std::span{ long_block }.first(8));

    // words of 64 bits: draft-krovetz-rc6-rc5-vectors-00
    std::vector<uint8_t> seq(32);
    for (size_t i = 0; i < seq.size(); ++i) seq[i] = static_cast<uint8_t>(i);
    DATAFORGE_TEST(int8 | rc6_qrk<64>(24, std::span{ seq }.first(24)) / int8 | base16l, std::span{ seq }.first(32), "c002de050bd55e5d36864ab9853338e6dc4a1326c6bdaaeb1bc9e4fd67886617"sv);
    DATAFORGE_TEST(base16l | int8 / rc6_qrk<64>(24, std::span{ seq }.first(24)) | int8, "c002de050bd55e5d36864ab9853338e6dc4a1326c6bdaaeb1bc9e4fd67886617"sv, std::span{ seq }.first(32));
    DATAFORGE_TEST(int8 | rc6_qrk<64>(20, std::span{ long_key }) / int8 | base16l, std::span{ seq }.first(32), "534c75cf1db67e62a87927e149dc7ae38b9eda908641c8d89d46636f81645461"sv);
    DATAFORGE_TEST(base16l | int8 / rc6_qrk<64>(20, std::span{ long_key }) | int8, "534c75cf1db67e62a87927e149dc7ae38b9eda908641c8d89d46636f81645461"sv, std::span{ seq }.first(32));

    // an empty key is one zero word
    DATAFORGE_TEST(int8 | rc6_qrk<32>(20, std::span{ seq }.first(0)) / int8 | base16l, std::span{ seq }.first(16), "9dc2e7c5cb625eec6ab730f7fb827584"sv);
    DATAFORGE_TEST(base16l | int8 / rc6_qrk<32>(20, std::span{ seq }.first(0)) | int8, "9dc2e7c5cb625eec6ab730f7fb827584"sv, std::span{ seq }.first(16));
}

void des_test()
{
    auto example0 = "The quick brown fox jumps over the lazy dog."sv;
    std::array<unsigned char, 8> key64 = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 };

    auto result = "2E1CC3F24E6912B8BECEB54FB51C60934C982444E3CDFCED8C82B277FE0BDC17A59353174D896A426ABD3F5059DAEAC0"sv;
    DATAFORGE_TEST(int8 | des_qrk(1u, key64) / int8 | base16u, example0, result);
    DATAFORGE_TEST(base16u | int8 / des_qrk(1u, key64) | int8, result, "The quick brown fox jumps over the lazy dog.\x0\x0\x0\x0"sv);

    std::array<unsigned char, 8> iv = { 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef };

    result = "E1295492CFAA94CA573CBE3446BAA5AB926B76C972CDEE80FF6D5A201A1A106EF746F86E32098430DBA4B21F4E27E436"sv;
    DATAFORGE_TEST(int8 | des_qrk(1u, key64, cipher_mode_type::CBC, iv) / int8 | base16u, example0, result);
    DATAFORGE_TEST(base16u | int8 / des_qrk(1u, key64, cipher_mode_type::CBC, iv) | int8, result, "The quick brown fox jumps over the lazy dog.\x0\x0\x0\x0"sv);

    result = "E1295492CFAA94CA573CBE3446BAA5AB926B76C972CDEE80FF6D5A201A1A106EF746F86E32098430CD3F7023A4C22B1F"sv;
    DATAFORGE_TEST(int8 | des_qrk(1u, key64, cipher_mode_type::CBC, iv, padding_type::pkcs) / int8 | base16u, example0, result);
    DATAFORGE_TEST(base16u | int8 / des_qrk(1u, key64, cipher_mode_type::CBC, iv, padding_type::pkcs) | int8, result, example0);

    result = "D6372DEC8C1D4093FE2B242C7EE74A6DD70BDC5F7177DA6747DE2D753260437767C0C6A3B8DB958844CE4478EBEF721B"sv;
    DATAFORGE_TEST(int8 | des_qrk(1u, key64, cipher_mode_type::CFB, iv, padding_type::pkcs) / int8 | base16u, example0, result);
    DATAFORGE_TEST(base16u | int8 / des_qrk(1u, key64, cipher_mode_type::CFB, iv, padding_type::pkcs) | int8, result, example0);

    result = "D6372DEC8C1D40932BA83D1BC1DEB4D35461BC1E6B1839B0C1BC0E7D27DFA9373B14A920E57A7D500A910F2FF8DF6C3D"sv;
    DATAFORGE_TEST(int8 | des_qrk(1u, key64, cipher_mode_type::OFB, iv, padding_type::pkcs) / int8 | base16u, example0, result);
    DATAFORGE_TEST(base16u | int8 / des_qrk(1u, key64, cipher_mode_type::OFB, iv, padding_type::pkcs) | int8, result, example0);

    result = "D6372DEC8C1D409372101BE339713CA0C83648E3433121EECC74E26F4DD551FCDCABE17AC1859EF7E2AA0C8037D4D0F6"sv;
    DATAFORGE_TEST(int8 | des_qrk(1u, key64, cipher_mode_type::CTR, iv, padding_type::pkcs) / int8 | base16u, example0, result);
    DATAFORGE_TEST(base16u | int8 / des_qrk(1u, key64, cipher_mode_type::CTR, iv, padding_type::pkcs) | int8, result, example0);

    result = "E1295492CFAA94CAE26CB0F0FB8C960090571F8F56D09F92083E41B64F9B6E3F455628C26FA2793BD787C54EC13A5E59"sv;
    DATAFORGE_TEST(int8 | des_qrk(1u, key64, cipher_mode_type::PCBC, iv, padding_type::pkcs) / int8 | base16u, example0, result);
    DATAFORGE_TEST(base16u | int8 / des_qrk(1u, key64, cipher_mode_type::PCBC, iv, padding_type::pkcs) | int8, result, example0);

    std::array<unsigned char, 24> key192 = {
       0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
       0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
       0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80 };

    result = "160A2DF48C4769DEB288C27270062AC0C1B5CCAC172E5827D9C8A941CFFB82BD760EEC01569D0FF9909398995CB0A1D6"sv;
    DATAFORGE_TEST(int8 | des_qrk(3u, key192) / int8 | base16u, example0, result);
    DATAFORGE_TEST(base16u | int8 / des_qrk(3u, key192) | int8, result, "The quick brown fox jumps over the lazy dog.\x0\x0\x0\x0"sv);

    // two keys: K1, K2, K1 (OpenSSL des-ede-cbc)
    std::array<unsigned char, 16> key128 = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    std::array<unsigned char, 24> key121 = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07 };
    std::array<unsigned char, 8> iv2 = { 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7 };

    result = "EE5D39479C4DD41BD31EF31BCB0219A81722E90484A8BCEE37D8BC08832447E12800E3CFB9442E4A14FC585552B59ECA"sv;
    DATAFORGE_TEST(int8 | des(2, key128, cbc(iv2, padding_type::pkcs)) / int8 | base16u, example0, result);
    DATAFORGE_TEST(base16u | int8 / des(2, key128, cbc(iv2, padding_type::pkcs)) | int8, result, example0);
    DATAFORGE_TEST(int8 | des(3, key121, cbc(iv2, padding_type::pkcs)) / int8 | base16u, example0, result);

    // EEE with two keys: the same as with three, the third the first
    std::string eee2, eee3, back;
    (quark_push_iterator{ int8 | des(2, key128, cbc(iv2, padding_type::pkcs), false) / int8 | base16u, std::back_inserter(eee2) } << example0).finish();
    (quark_push_iterator{ int8 | des(3, key121, cbc(iv2, padding_type::pkcs), false) / int8 | base16u, std::back_inserter(eee3) } << example0).finish();
    EXPECT_EQ(eee2, eee3);
    EXPECT_NE(eee2, result);
    (quark_push_iterator{ base16u | int8 / des(2, key128, cbc(iv2, padding_type::pkcs), false) | int8, std::back_inserter(back) } << std::string_view{ eee2 }).finish();
    EXPECT_EQ(back, example0);
}

void aes_test()
{
    auto example0 = "The quick brown fox jumps over the lazy dog."sv;
    auto key128 = "123456789abcdef0"_bs;

    auto result = "375CC68B56C49292847046AC5BAA10BE0B6DBA6C6E934BC7758ECAD6FB365070835D737344930915348D143F036B0B7A"sv;
    DATAFORGE_TEST(int8 | aes(128, key128, cipher_mode_type::ECB, ""_bs, padding_type::pkcs) / int8 | base16u, example0, result);
    DATAFORGE_TEST(base16u | int8 / aes(128, key128, cipher_mode_type::ECB, ""_bs, padding_type::pkcs) | int8, result, example0);
    
    auto key192 = "123456789abcdef012345678"_bs;
    result = "A2B7C53E42715F085AE7443584FA50D21A52E102FE9B432682150E6C425E8CE3FCE69D1401402EA996C56C8E91BFDE47"sv;
    DATAFORGE_TEST(int8 | aes(128, key192, cipher_mode_type::ECB, ""_bs, padding_type::pkcs) / int8 | base16u, example0, result);
    DATAFORGE_TEST(base16u | int8 / aes(128, key192, cipher_mode_type::ECB, ""_bs, padding_type::pkcs) | int8, result, example0);

    auto key256 = "123456789abcdef0123456789abcdef0"_bs;
    result = "CF74EDED2B95B0A6E6AF608E61AEB92FECF001C0C118F4C6E6F16E5B6CB44B53010D228C037AC8AA47879275BF086573"sv;
    DATAFORGE_TEST(int8 | aes(128, key256, cipher_mode_type::ECB, ""_bs, padding_type::pkcs) / int8 | base16u, example0, result);
    DATAFORGE_TEST(base16u | int8 / aes(128, key256, cipher_mode_type::ECB, ""_bs, padding_type::pkcs) | int8, result, example0);

    std::vector<uint8_t> iv(16, 0x31);
    result = "A5D4B09435E308DF4CDEE63AC7A8E66FFEB0A3573A2B031C8F9584ED55DE42006CC8682F65EF603F96502B44B2119886"sv;
    DATAFORGE_TEST(int8 | aes(128, key128, cipher_mode_type::CBC, iv, padding_type::pkcs) / int8 | base16u, example0, result);
    DATAFORGE_TEST(base16u | int8 / aes(128, key128, cipher_mode_type::CBC, iv, padding_type::pkcs) | int8, result, example0);

    result = "64618D5C216C28A389D434882D27032FA0C2544BCE8D3E79298869C3AD9AA8B30209CD623F183670089E36CDA494B32B"sv;
    DATAFORGE_TEST(int8 | aes(128, key192, cipher_mode_type::CBC, iv, padding_type::pkcs) / int8 | base16u, example0, result);
    DATAFORGE_TEST(base16u | int8 / aes(128, key192, cipher_mode_type::CBC, iv, padding_type::pkcs) | int8, result, example0);

    result = "E53462932E513B64061E548A807971F3DB4829B5EF8E9AF8F3C956F181E264471E52B27DCFEA7F0D9EAA4DDF3C9E4424"sv;
    DATAFORGE_TEST(int8 | aes(128, key256, cipher_mode_type::CBC, iv, padding_type::pkcs) / int8 | base16u, example0, result);
    DATAFORGE_TEST(base16u | int8 / aes(128, key256, cipher_mode_type::CBC, iv, padding_type::pkcs) | int8, result, example0);
}

void belt_test()
{
    auto flt = filter<char>([](char c) { return c != ' '; });
    auto grp = grouped_chars(8, ""_sp, ""_sp, " "_sp);

    // encrypt/decrypt one block
    std::vector<char> key;
    (quark_push_iterator{ int8 | flt / base16u | int8, std::back_inserter(key) } << "E9DEE72C 8F0C0FA6 2DDB49F4 6F739647 06075316 ED247A37 39CBA383 03A98BF6"sv).finish();

    DATAFORGE_TEST(int8 | flt / base16u | int8 | belt(key, cipher_mode_type::ECB, ""_bs, padding_type::none) / int8 | base16u | grp, "B194BAC8 0A08F53B 366D008E 584A5DE4"sv, "69CCA1C9 3557C9E3 D66BC3E0 FA88FA6E"sv);
    DATAFORGE_TEST(int8 | flt / base16u | int8 / belt(key, cipher_mode_type::ECB, ""_bs, padding_type::none) | int8 | base16u | grp, "69CCA1C9 3557C9E3 D66BC3E0 FA88FA6E"sv, "B194BAC8 0A08F53B 366D008E 584A5DE4"sv);
    
    std::vector<char> key1;
    (quark_push_iterator{ int8 | flt / base16u | int8, std::back_inserter(key1) } << "92BD9B1C E5D14101 5445FBC9 5E4D0EF2 682080AA 227D642F 2687F934 90405511"sv).finish();
    DATAFORGE_TEST(int8 | flt / base16u | int8 | belt(key1, cipher_mode_type::ECB, ""_bs, padding_type::none) / int8 | base16u | grp, "0DC53006 00CAB840 B38448E5 E993F421"sv, "E12BDC1A E28257EC 703FCCF0 95EE8DF1"sv);
    DATAFORGE_TEST(int8 | flt / base16u | int8 / belt(key1, cipher_mode_type::ECB, ""_bs, padding_type::none) | int8 | base16u | grp, "E12BDC1A E28257EC 703FCCF0 95EE8DF1"sv, "0DC53006 00CAB840 B38448E5 E993F421"sv);

    // encrypt/decrypt by belt-ecb
    auto in0 = "B194BAC8 0A08F53B 366D008E 584A5DE4 8504FA9D 1BB6C7AC 252E72C2 02FDCE0D 5BE3D612 17B96181 FE6786AD 716B890B"sv;
    auto out0 = "69CCA1C9 3557C9E3 D66BC3E0 FA88FA6E 5F23102E F1097107 75017F73 806DA9DC 46FB2ED2 CE771F26 DCB5E5D1 569F9AB0"sv;

    DATAFORGE_TEST(int8 | flt / base16u | int8 | belt(key, cipher_mode_type::ECB, ""_bs, padding_type::none) / int8 | base16u | grp, in0, out0);
    DATAFORGE_TEST(int8 | flt / base16u | int8 / belt(key, cipher_mode_type::ECB, ""_bs, padding_type::none) | int8 | base16u | grp, out0, in0);

    auto in1 = "B194BAC8 0A08F53B 366D008E 584A5DE4 8504FA9D 1BB6C7AC 252E72C2 02FDCE0D 5BE3D612 17B96181 FE6786AD 716B89"sv;
    auto out1 = "69CCA1C9 3557C9E3 D66BC3E0 FA88FA6E 36F00CFE D6D1CA14 98C12798 F4BEB207 5F23102E F1097107 75017F73 806DA9"sv;

    DATAFORGE_TEST(int8 | flt / base16u | int8 | belt(key, cipher_mode_type::ECB, ""_bs, padding_type::none) / int8 | base16u | grp, in1, out1);
    DATAFORGE_TEST(int8 | flt / base16u | int8 / belt(key, cipher_mode_type::ECB, ""_bs, padding_type::none) | int8 | base16u | grp, out1, in1);

    auto out2 = "E12BDC1A E28257EC 703FCCF0 95EE8DF1 C1AB7638 9FE678CA F7C6F860 D5BB9C4F F33C657B 637C306A DD4EA779 9EB23D31"sv;
    auto in2 = "0DC53006 00CAB840 B38448E5 E993F421 E55A239F 2AB5C5D5 FDB6E81B 40938E2A 54120CA3 E6E19C7A D750FC35 31DAEAB7"sv;

    DATAFORGE_TEST(int8 | flt / base16u | int8 | belt(key1, cipher_mode_type::ECB, ""_bs, padding_type::none) / int8 | base16u | grp, in2, out2);
    DATAFORGE_TEST(int8 | flt / base16u | int8 / belt(key1, cipher_mode_type::ECB, ""_bs, padding_type::none) | int8 | base16u | grp, out2, in2);

    auto out3 = "E12BDC1A E28257EC 703FCCF0 95EE8DF1 C1AB7638 9FE678CA F7C6F860 D5BB9C4F F33C657B"sv;
    auto in3 = "0DC53006 00CAB840 B38448E5 E993F421 5780A6E2 B69EAFBB 258726D7 B6718523 E55A239F"sv;
    DATAFORGE_TEST(int8 | flt / base16u | int8 | belt(key1, cipher_mode_type::ECB, ""_bs, padding_type::none) / int8 | base16u | grp, in3, out3);
    DATAFORGE_TEST(int8 | flt / base16u | int8 / belt(key1, cipher_mode_type::ECB, ""_bs, padding_type::none) | int8 | base16u | grp, out3, in3);

    std::vector<char> iv;
    (quark_push_iterator{ int8 | flt / base16u | int8, std::back_inserter(iv) } << "BE329713 43FC9A48 A02A885F 194B09A1"sv).finish();

    auto out0_cbc = "10116EFA E6AD58EE 14852E11 DA1B8A74 5CF2480E 8D03F1C1 9492E53E D3A70F60 657C1EE8 C0E0AE5B 58388BF8 A68E3309"sv;
    DATAFORGE_TEST(int8 | flt / base16u | int8 | belt(key, cipher_mode_type::CBC, iv, padding_type::none) / int8 | base16u | grp, in0, out0_cbc);
    DATAFORGE_TEST(int8 | flt / base16u | int8 / belt(key, cipher_mode_type::CBC, iv, padding_type::none) | int8 | base16u | grp, out0_cbc, in0);

    auto in4_cbc = "B194BAC8 0A08F53B 366D008E 584A5DE4 8504FA9D 1BB6C7AC 252E72C2 02FDCE0D 5BE3D612"sv;
    auto out4_cbc = "10116EFA E6AD58EE 14852E11 DA1B8A74 6A9BBADC AF73F968 F875DEDC 0A44F6B1 5CF2480E"sv;
    DATAFORGE_TEST(int8 | flt / base16u | int8 | belt(key, cipher_mode_type::CBC, iv, padding_type::none) / int8 | base16u | grp, in4_cbc, out4_cbc);
    DATAFORGE_TEST(int8 | flt / base16u | int8 / belt(key, cipher_mode_type::CBC, iv, padding_type::none) | int8 | base16u | grp, out4_cbc, in4_cbc);

    std::vector<char> iv1;
    (quark_push_iterator{ int8 | flt / base16u | int8, std::back_inserter(iv1) } << "7ECDA4D0 1544AF8C A58450BF 66D2E88A"sv).finish();

    auto in5_cbc = "730894D6 158E17CC 1600185A 8F411CAB 0471FF85 C8379239 8D8924EB D57D03DB 95B97A9B 7907E4B0 20960455 E46176F8"sv;
    auto out5_cbc = "E12BDC1A E28257EC 703FCCF0 95EE8DF1 C1AB7638 9FE678CA F7C6F860 D5BB9C4F F33C657B 637C306A DD4EA779 9EB23D31"sv;
    DATAFORGE_TEST(int8 | flt / base16u | int8 | belt(key1, cipher_mode_type::CBC, iv1, padding_type::none) / int8 | base16u | grp, in5_cbc, out5_cbc);
    DATAFORGE_TEST(int8 | flt / base16u | int8 / belt(key1, cipher_mode_type::CBC, iv1, padding_type::none) | int8 | base16u | grp, out5_cbc, in5_cbc);

    auto in6_cbc = "730894D6 158E17CC 1600185A 8F411CAB B6AB7AF8 541CF857 55B8EA27 239F08D2 166646E4"sv;
    auto out6_cbc = "E12BDC1A E28257EC 703FCCF0 95EE8DF1 C1AB7638 9FE678CA F7C6F860 D5BB9C4F F33C657B"sv;
    DATAFORGE_TEST(int8 | flt / base16u | int8 | belt(key1, cipher_mode_type::CBC, iv1, padding_type::none) / int8 | base16u | grp, in6_cbc, out6_cbc);
    DATAFORGE_TEST(int8 | flt / base16u | int8 / belt(key1, cipher_mode_type::CBC, iv1, padding_type::none) | int8 | base16u | grp, out6_cbc, in6_cbc);

    // cfb
    auto in0_cfb = "B194BAC8 0A08F53B 366D008E 584A5DE4 8504FA9D 1BB6C7AC 252E72C2 02FDCE0D 5BE3D612 17B96181 FE6786AD 716B890B"sv;
    auto out0_cfb = "C31E490A 90EFA374 626CC99E 4B7B8540 A6E48685 464A5A06 849C9CA7 69A1B0AE 55C2CC59 39303EC8 32DD2FE1 6C8E5A1B"sv;
    DATAFORGE_TEST(int8 | flt / base16u | int8 | belt(key, cipher_mode_type::CFB, iv, padding_type::none) / int8 | base16u | grp, in0_cfb, out0_cfb);
    DATAFORGE_TEST(int8 | flt / base16u | int8 / belt(key, cipher_mode_type::CFB, iv, padding_type::none) | int8 | base16u | grp, out0_cfb, in0_cfb);

    auto in1_cfb = "FA9D107A 86F375EE 65CD1DB8 81224BD0 16AFF814 938ED39B 3361ABB0 BF0851B6 52244EB0 6842DD4C 94AA4500 774E40BB"sv;
    auto out1_cfb = "E12BDC1A E28257EC 703FCCF0 95EE8DF1 C1AB7638 9FE678CA F7C6F860 D5BB9C4F F33C657B 637C306A DD4EA779 9EB23D31"sv;
    DATAFORGE_TEST(int8 | flt / base16u | int8 | belt(key1, cipher_mode_type::CFB, iv1, padding_type::none) / int8 | base16u | grp, in1_cfb, out1_cfb);
    DATAFORGE_TEST(int8 | flt / base16u | int8 / belt(key1, cipher_mode_type::CFB, iv1, padding_type::none) | int8 | base16u | grp, out1_cfb, in1_cfb);

    // ctr
    auto in0_ctr = "B194BAC8 0A08F53B 366D008E 584A5DE4 8504FA9D 1BB6C7AC 252E72C2 02FDCE0D 5BE3D612 17B96181 FE6786AD 716B890B"sv;
    auto out0_ctr = "52C9AF96 FF50F644 35FC43DE F56BD797 D5B5B1FF 79FB4125 7AB9CDF6 E63E81F8 F0034147 3EAE4098 33622DE0 5213773A"sv;
    DATAFORGE_TEST(int8 | flt / base16u | int8 | belt(key, cipher_mode_type::CTR, iv, padding_type::none) / int8 | base16u | grp, in0_ctr, out0_ctr);
    DATAFORGE_TEST(int8 | flt / base16u | int8 / belt(key, cipher_mode_type::CTR, iv, padding_type::none) | int8 | base16u | grp, out0_ctr, in0_ctr);

    auto in1_ctr = "DF181ED0 08A20F43 DCBBB936 50DAD34B 389CDEE5 826D40E2 D4BD80F4 9A93F5D2 12F63331 66456F16 9043CC5F"sv;
    auto out1_ctr = "E12BDC1A E28257EC 703FCCF0 95EE8DF1 C1AB7638 9FE678CA F7C6F860 D5BB9C4F F33C657B 637C306A DD4EA779"sv;
    DATAFORGE_TEST(int8 | flt / base16u | int8 | belt(key1, cipher_mode_type::CTR, iv1, padding_type::none) / int8 | base16u | grp, in1_ctr, out1_ctr);
    DATAFORGE_TEST(int8 | flt / base16u | int8 / belt(key1, cipher_mode_type::CTR, iv1, padding_type::none) | int8 | base16u | grp, out1_ctr, in1_ctr);
}

void magma_test()
{
    //auto flt = filter<char>([](char c) { return c != ' '; });
    std::vector<char> key;
    (quark_push_iterator{ base16l | int8, std::back_inserter(key) } << "ffeeddccbbaa99887766554433221100f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"sv).finish();

    DATAFORGE_TEST(base16u | int8 | magma(key, cipher_mode_type::ECB, ""_bs, padding_type::none) / int8 | base16l, "fedcba9876543210"sv, "4ee901e5c2d8ca3d"sv);
    DATAFORGE_TEST(base16u | int8 / magma(key, cipher_mode_type::ECB, ""_bs, padding_type::none) | int8 | base16l, "4ee901e5c2d8ca3d"sv, "fedcba9876543210"sv);
    DATAFORGE_TEST(base16u | int8 | magma(key, cipher_mode_type::ECB, ""_bs, padding_type::none) / int8 | base16l, "92def06b3c130a59"sv, "2b073f0494f372a0"sv);
    DATAFORGE_TEST(base16u | int8 / magma(key, cipher_mode_type::ECB, ""_bs, padding_type::none) | int8 | base16l, "2b073f0494f372a0"sv, "92def06b3c130a59"sv);

    // GOST R 34.13-2015 A.2.2: CTR, the counter is IV || 0^32, incremented as a big-endian number
    const std::vector<unsigned char> ctr_iv{ 0x12, 0x34, 0x56, 0x78 };
    const auto mpt = "92def06b3c130a59db54c704f8189d204a98fb2e67a8024c8912409b17b57e41"sv;
    const auto mct = "4e98110c97b7b93c3e250d93d6e85d69136d868807b2dbef568eb680ab52a12d"sv;
    DATAFORGE_TEST(base16l | int8 | magma(key, ctr(ctr_iv)) / int8 | base16l, mpt, mct);
    DATAFORGE_TEST(base16l | int8 / magma(key, ctr(ctr_iv)) | int8 | base16l, mct, mpt);
}

namespace {

struct gcm_vector
{
    std::string_view key, iv, aad, pt, ct, tag;
};

// The Galois/Counter Mode of Operation (GCM), McGrew & Viega, Appendix B: test cases 1-6, 7, 8, 13, 14, 16
const gcm_vector aes_gcm_vectors[] = {
    { "00000000000000000000000000000000", "000000000000000000000000", "", "", "", "58e2fccefa7e3061367f1d57a4e7455a" },
    { "00000000000000000000000000000000", "000000000000000000000000", "",
      "00000000000000000000000000000000", "0388dace60b6a392f328c2b971b2fe78", "ab6e47d42cec13bdf53a67b21257bddf" },
    { "feffe9928665731c6d6a8f9467308308", "cafebabefacedbaddecaf888", "",
      "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
      "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985",
      "4d5c2af327cd64a62cf35abd2ba6fab4" },
    { "feffe9928665731c6d6a8f9467308308", "cafebabefacedbaddecaf888", "feedfacedeadbeeffeedfacedeadbeefabaddad2",
      "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
      "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091",
      "5bc94fbc3221a5db94fae95ae7121a47" },
    { "feffe9928665731c6d6a8f9467308308", "cafebabefacedbad", "feedfacedeadbeeffeedfacedeadbeefabaddad2",
      "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
      "61353b4c2806934a777ff51fa22a4755699b2a714fcdc6f83766e5f97b6c742373806900e49f24b22b097544d4896b424989b5e1ebac0f07c23f4598",
      "3612d2e79e3b0785561be14aaca2fccb" },
    { "feffe9928665731c6d6a8f9467308308",
      "9313225df88406e555909c5aff5269aa6a7a9538534f7da1e4c303d2a318a728c3c0c95156809539fcf0e2429a6b525416aedbf5a0de6a57a637b39b",
      "feedfacedeadbeeffeedfacedeadbeefabaddad2",
      "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
      "8ce24998625615b603a033aca13fb894be9112a5c3a211a8ba262a3cca7e2ca701e4a9a4fba43c90ccdcb281d48c7c6fd62875d2aca417034c34aee5",
      "619cc5aefffe0bfa462af43c1699d050" },
    { "000000000000000000000000000000000000000000000000", "000000000000000000000000", "", "", "", "cd33b28ac773f74ba00ed1f312572435" },
    { "000000000000000000000000000000000000000000000000", "000000000000000000000000", "",
      "00000000000000000000000000000000", "98e7247c07f0fe411c267e4384b0f600", "2ff58d80033927ab8ef4d4587514f0fb" },
    { "0000000000000000000000000000000000000000000000000000000000000000", "000000000000000000000000", "", "", "", "530f8afbc74536b9a963b4f1c4cb738b" },
    { "0000000000000000000000000000000000000000000000000000000000000000", "000000000000000000000000", "",
      "00000000000000000000000000000000", "cea7403d4d606b6e074ec5d3baf39d18", "d0d1c8a799996bf0265b98b5d48ab919" },
    { "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308", "cafebabefacedbaddecaf888", "feedfacedeadbeeffeedfacedeadbeefabaddad2",
      "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
      "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
      "76fc6ece0f4e1768cddf8853bb2d551b" },
};

// GCM of any 128-bit block cipher: round trip, chunked input, CTR cross-check, tampering
// make_ctr: a cipher with the same key in CTR mode whose counter is a big-endian 128-bit number
// (as GCM's inc32 for short messages), or nullptr to skip the cross-check
template <typename MakeT, typename MakeCtrT>
void gcm_generic_check(MakeT make, MakeCtrT make_ctr, std::string const& name)
{
    SCOPED_TRACE(name);
    std::vector<unsigned char> iv = from_hex("cafebabefacedbaddecaf888");
    std::vector<unsigned char> aad = from_hex("feedfacedeadbeef");
    std::vector<unsigned char> pt(77);
    for (size_t i = 0; i < pt.size(); ++i) pt[i] = static_cast<unsigned char>(i * 7 + 1);

    std::string expected = push_chunked(int8 | make(gcm(iv, aad)) / int8, pt, pt.size());
    ASSERT_EQ(expected.size(), (pt.size() + 16) * 2);

    if constexpr (!std::is_null_pointer_v<MakeCtrT>) {
        // GCM ciphertext is CTR with the counter starting at IV || 00000002
        std::vector<unsigned char> ctr_iv = iv;
        ctr_iv.insert(ctr_iv.end(), { 0, 0, 0, 2 });
        EXPECT_EQ(push_chunked(int8 | make_ctr(ctr(ctr_iv)) / int8, pt, pt.size()), expected.substr(0, pt.size() * 2));
    }

    std::vector<unsigned char> ct = from_hex(expected);
    for (size_t chunk : { 1, 3, 15, 16, 17, 31, 32, 33, 100 }) {
        EXPECT_EQ(push_chunked(int8 | make(gcm(iv, aad)) / int8, pt, chunk), expected) << "chunk " << chunk;
        EXPECT_EQ(push_chunked(make(gcm(iv, aad)) | int8, ct, chunk), to_hex(pt)) << "chunk " << chunk;
    }

    // pull: a block at a time
    {
        std::vector<unsigned char> out;
        quark_pull_iterator it{ make(gcm(iv, aad)) | int8, ct };
        for (auto sp = *it; !sp.empty(); sp = *it) {
            out.insert(out.end(), sp.begin(), sp.end());
            ++it;
        }
        EXPECT_EQ(to_hex(out), to_hex(pt));
    }

    std::vector<unsigned char> bad = ct;
    bad[5] ^= 1; // ciphertext
    CONV_PUSH_EXCEPTION_TEST(make(gcm(iv, aad)) | int8, bad, "authentication failed");
    pull_expect_error(make(gcm(iv, aad)) | int8, bad, "authentication failed");
    bad = ct;
    bad.back() ^= 0x80; // tag
    CONV_PUSH_EXCEPTION_TEST(make(gcm(iv, aad)) | int8, bad, "authentication failed");
    pull_expect_error(make(gcm(iv, aad)) | int8, bad, "authentication failed");
    std::vector<unsigned char> other_aad = aad;
    other_aad[0] ^= 1;
    CONV_PUSH_EXCEPTION_TEST(make(gcm(iv, other_aad)) | int8, ct, "authentication failed");
    pull_expect_error(make(gcm(iv, other_aad)) | int8, ct, "authentication failed");
    std::vector<unsigned char> other_iv = iv;
    other_iv[0] ^= 1;
    CONV_PUSH_EXCEPTION_TEST(make(gcm(other_iv, aad)) | int8, ct, "authentication failed");
}

}

void gcm_test()
{
    for (auto const& v : aes_gcm_vectors) {
        auto key = from_hex(v.key);
        auto iv = from_hex(v.iv);
        auto aad = from_hex(v.aad);
        std::string ct_tag = std::string{ v.ct } + std::string{ v.tag };
        SCOPED_TRACE(ct_tag);

        DATAFORGE_TEST(base16l | int8 | aes(128, key, gcm(iv, aad)) / int8 | base16l, v.pt, ct_tag);
        DATAFORGE_TEST(base16l | int8 / aes(128, key, gcm(iv, aad)) | int8 | base16l, ct_tag, v.pt);

        // truncated tags
        for (size_t tsz : { 12, 8, 4 }) {
            std::string ct_short_tag = std::string{ v.ct } + std::string{ v.tag.substr(0, tsz * 2) };
            DATAFORGE_TEST(base16l | int8 | aes(128, key, gcm(iv, aad, tsz)) / int8 | base16l, v.pt, ct_short_tag);
            DATAFORGE_TEST(base16l | int8 / aes(128, key, gcm(iv, aad, tsz)) | int8 | base16l, ct_short_tag, v.pt);
        }
    }

    auto key = from_hex("feffe9928665731c6d6a8f9467308308");
    auto iv = from_hex("cafebabefacedbaddecaf888");

    // the input must contain at least the tag
    CONV_EXCEPTION_TEST(aes(128, key, gcm(iv)) | int8, ""sv, "insufficient input data");
    CONV_EXCEPTION_TEST(aes(128, key, gcm(iv)) | int8, from_hex("4d5c2af327cd64a62cf35abd2ba6fa"), "insufficient input data");
    CONV_EXCEPTION_TEST(aes(128, key, gcm(iv, ""_bs, 12)) | int8, from_hex("4d5c2af327cd64a62cf35a"), "insufficient input data");

    // wrong parameters
    CONV_EXCEPTION_TEST(int8 | aes(192, from_hex("000102030405060708090a0b0c0d0e0f"), gcm(iv)) / int8, ""sv, "GCM requires a 128-bit block cipher");
    CONV_EXCEPTION_TEST(int8 | aes(128, key, gcm(iv, ""_bs, 10)) / int8, ""sv, "GCM: wrong tag size");
    CONV_EXCEPTION_TEST(int8 | aes(128, key, gcm(""_bs)) / int8, ""sv, "GCM: empty IV");

    // one encrypter - one message
    {
        auto pt = from_hex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72");
        auto ct = from_hex(push_chunked(int8 | aes(128, key, gcm(iv)) / int8, pt, pt.size()));

        std::vector<unsigned char> out;
        quark_push_iterator it{ int8 | aes(128, key, gcm(iv)) / int8, std::back_inserter(out) };
        it << std::span{ pt };
        it.finish();
        EXPECT_THROW_PREFIX(it << std::span{ pt }, "GCM: IV reuse");
        EXPECT_THROW_PREFIX(it.finish(), "GCM: IV reuse");

        // an empty message uses the IV as well
        quark_push_iterator it_empty{ int8 | aes(128, key, gcm(iv)) / int8, std::back_inserter(out) };
        it_empty.finish();
        EXPECT_THROW_PREFIX(it_empty.finish(), "GCM: IV reuse");

        // pull: reset after the whole message
        std::span<const unsigned char> in{ pt };
        quark_pull_iterator pit{ int8 | aes(128, key, gcm(iv)) / int8, in };
        for (auto sp = *pit; !sp.empty(); sp = *pit) ++pit;
        pit.reset(in);
        EXPECT_THROW_PREFIX(*pit, "GCM: IV reuse");

        // pull: reset after a part of the message (a key stream block is already out)
        quark_pull_iterator pit2{ int8 | aes(128, key, gcm(iv)) / int8, in };
        EXPECT_EQ((*pit2).size(), 16u);
        pit2.reset(in);
        EXPECT_THROW_PREFIX(*pit2, "GCM: IV reuse");

        // decrypters can be reused
        std::vector<unsigned char> dec;
        std::span<const unsigned char> cin{ ct };
        quark_pull_iterator dit{ aes(128, key, gcm(iv)) | int8, cin };
        for (int round = 0; round < 2; ++round) {
            dec.clear();
            for (auto sp = *dit; !sp.empty(); sp = *dit) {
                dec.insert(dec.end(), sp.begin(), sp.end());
                ++dit;
            }
            EXPECT_EQ(to_hex(dec), to_hex(pt)) << "round " << round;
            dit.reset(cin);
        }
    }

    gcm_generic_check(
        [&key](auto mode) { return aes(128, key, mode); },
        [&key](auto mode) { return aes(128, key, mode); },
        "aes");

    auto kkey = from_hex("8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef");
    gcm_generic_check(
        [&kkey](auto mode) { return kuznyechik(kkey, mode); },
        [&kkey](auto mode) { return kuznyechik(kkey, mode); },
        "kuznyechik");
    auto key256 = from_hex("e9dee72c8f0c0fa62ddb49f46f73964706075316ed247a3739cba38303a98bf6");
    gcm_generic_check([&key256](auto mode) { return belt(key256, mode); }, nullptr, "belt"); // belt's CTR counts differently
    gcm_generic_check(
        [&key](auto mode) { return rc6<32>(20, key, mode); },
        [&key](auto mode) { return rc6<32>(20, key, mode); },
        "rc6<32>");
    gcm_generic_check(
        [&key](auto mode) { return rc5<64>(16, key, mode); },
        [&key](auto mode) { return rc5<64>(16, key, mode); },
        "rc5<64>");
}

// RFC 9058, Appendix A.2: Magma
// GOST R 34.12-2015 (RFC 7801) and GOST R 34.13-2015 examples; OFB, CBC, CFB with a 128-bit IV
// (the standard's examples use a 256-bit IV register; these vectors come from gost-engine,
// test_ciphers.c, generated with the TC26 reference implementation)
void kuznyechik_test()
{
    auto key = from_hex("8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef");
    const std::string_view pt =
        "1122334455667700ffeeddccbbaa998800112233445566778899aabbcceeff0a"
        "112233445566778899aabbcceeff0a002233445566778899aabbcceeff0a0011";
    auto iv_ctr = from_hex("1234567890abcef0");
    auto iv = from_hex("1234567890abcef0a1b2c3d4e5f00112");

    struct mode_vector { cipher_mode_type cmt; std::vector<unsigned char> const* iv; std::string_view ct; };
    const mode_vector vectors[] = {
        { cipher_mode_type::ECB, nullptr,
          "7f679d90bebc24305a468d42b9d4edcdb429912c6e0032f9285452d76718d08b"
          "f0ca33549d247ceef3f5a5313bd4b157d0b09ccde830b9eb3a02c4c5aa8ada98" },
        { cipher_mode_type::CTR, &iv_ctr,
          "f195d8bec10ed1dbd57b5fa240bda1b885eee733f6a13e5df33ce4b33c45dee4"
          "a5eae88be6356ed3d5e877f13564a3a5cb91fab1f20cbab6d1c6d15820bdba73" },
        { cipher_mode_type::OFB, &iv,
          "81800a59b1842b24ff1f795e897abd95779146db2d93a94ed93cf68b32397f19"
          "e93c9e57441d870545f24036a58ceea3cf3f0061d56423545b960d864cc868da" },
        { cipher_mode_type::CBC, &iv,
          "689972d4a085fa4d90e52e3d6d7dcc27abf170b2b226c3010ccfa136d659cdaa"
          "ca719272ab1d438e15507d521ecd5522e01108ff8d9d3a6d8ca2a533fa614e71" },
        { cipher_mode_type::CFB, &iv,
          "81800a59b1842b24ff1f795e897abd9568c1b99c4df59cc7951e3739b5b3cdbf"
          "073f4dd2d6deb3cfb026545f7af1d8e8e1c852e9a8567162dbb5da7f66dea926" },
    };
    for (auto const& v : vectors) {
        SCOPED_TRACE(static_cast<int>(v.cmt));
        cbyte_span_t ivs = v.iv ? cbyte_span_t{ *v.iv } : cbyte_span_t{};
        DATAFORGE_TEST(base16l | int8 | kuznyechik(key, v.cmt, ivs, padding_type::none) / int8 | base16l, pt, v.ct);
        DATAFORGE_TEST(base16l | int8 / kuznyechik(key, v.cmt, ivs, padding_type::none) | int8 | base16l, v.ct, pt);
    }

    // a wrong key size
    std::vector<unsigned char> short_key(16, 1);
    EXPECT_THROW_PREFIX((void)push_chunked(int8 | kuznyechik(short_key, ecb()) / int8, from_hex(pt), 16), "kuznyechik: wrong key size");
}

void mgm_test()
{
    struct mgm_vector { std::string_view key, nonce, aad, pt, ct, tag; };
    const mgm_vector vectors[] = {
        { "ffeeddccbbaa99887766554433221100f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff", "12def06b3c130a59",
          "01010101010101010202020202020202030303030303030304040404040404040505050505050505ea",
          "ffeeddccbbaa998811223344556677008899aabbcceeff0a001122334455667799aabbcceeff0a001122334455667788aabbcceeff0a001122334455667788"
          "99aabbcc",
          "c795066c5f9ea03b85113342459185ae1f2e00d6bf2b785d940470b8bb9c8e7d9a5dd3731f7ddc70ec27cb0ace6fa57670f65c646abb75d547aa37c3bcb5c34e"
          "03bb9c",
          "a7928069aa10fd10" },
        { "99aabbccddeeff0011223344556677fedcba98765432100123456789abcdef88", "0077665544332211", "",
          "22334455667700ff", "6a95e1426b259d4e", "334ee270450bec9e" },
    };

    for (auto const& v : vectors) {
        auto key = from_hex(v.key);
        auto nonce = from_hex(v.nonce);
        auto aad = from_hex(v.aad);
        std::string ct_tag = std::string{ v.ct } + std::string{ v.tag };
        SCOPED_TRACE(ct_tag);

        DATAFORGE_TEST(base16l | int8 | magma(key, mgm(nonce, aad)) / int8 | base16l, v.pt, ct_tag);
        DATAFORGE_TEST(base16l | int8 / magma(key, mgm(nonce, aad)) | int8 | base16l, ct_tag, v.pt);

        // truncated tag
        std::string ct_short_tag = std::string{ v.ct } + std::string{ v.tag.substr(0, 8) };
        DATAFORGE_TEST(base16l | int8 | magma(key, mgm(nonce, aad, 4)) / int8 | base16l, v.pt, ct_short_tag);
        DATAFORGE_TEST(base16l | int8 / magma(key, mgm(nonce, aad, 4)) | int8 | base16l, ct_short_tag, v.pt);

        auto pt = from_hex(v.pt);
        auto ct = from_hex(ct_tag);
        for (size_t chunk : { 1, 3, 7, 8, 9, 15, 16, 17, 100 }) {
            EXPECT_EQ(push_chunked(int8 | magma(key, mgm(nonce, aad)) / int8, pt, chunk), ct_tag) << "chunk " << chunk;
            EXPECT_EQ(push_chunked(magma(key, mgm(nonce, aad)) | int8, ct, chunk), std::string{ v.pt }) << "chunk " << chunk;
        }

        std::vector<unsigned char> bad = ct;
        bad.front() ^= 1; // ciphertext
        CONV_PUSH_EXCEPTION_TEST(magma(key, mgm(nonce, aad)) | int8, bad, "authentication failed");
        pull_expect_error(magma(key, mgm(nonce, aad)) | int8, bad, "authentication failed");
        bad = ct;
        bad.back() ^= 0x80; // tag
        CONV_PUSH_EXCEPTION_TEST(magma(key, mgm(nonce, aad)) | int8, bad, "authentication failed");
        pull_expect_error(magma(key, mgm(nonce, aad)) | int8, bad, "authentication failed");
        std::vector<unsigned char> other_nonce = nonce;
        other_nonce.back() ^= 1;
        CONV_PUSH_EXCEPTION_TEST(magma(key, mgm(other_nonce, aad)) | int8, ct, "authentication failed");
        std::vector<unsigned char> other_aad = aad;
        other_aad.push_back(0);
        CONV_PUSH_EXCEPTION_TEST(magma(key, mgm(nonce, other_aad)) | int8, ct, "authentication failed");
    }

    auto key = from_hex("ffeeddccbbaa99887766554433221100f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
    auto nonce = from_hex("12def06b3c130a59");

    // wrong parameters
    CONV_EXCEPTION_TEST(int8 | magma(key, mgm(from_hex("92def06b3c130a59"))) / int8, "a"sv, "MGM: the most significant bit of the nonce must be zero");
    CONV_EXCEPTION_TEST(int8 | magma(key, mgm(from_hex("12def06b3c130a"))) / int8, "a"sv, "MGM: wrong nonce size");
    CONV_EXCEPTION_TEST(int8 | magma(key, mgm(nonce, ""_bs, 3)) / int8, "a"sv, "MGM: wrong tag size");
    CONV_EXCEPTION_TEST(int8 | magma(key, mgm(nonce, ""_bs, 9)) / int8, "a"sv, "MGM: wrong tag size");

    // the message and the associated data must not both be empty
    CONV_EXCEPTION_TEST(int8 | magma(key, mgm(nonce)) / int8, ""sv, "MGM: empty message and empty associated data");
    CONV_EXCEPTION_TEST(magma(key, mgm(nonce)) | int8, from_hex("a7928069aa10fd10"), "MGM: empty message and empty associated data");
    // ... but either may be empty
    auto aad = from_hex("0101");
    std::string tag_only = push_chunked(int8 | magma(key, mgm(nonce, aad)) / int8, {}, 1);
    EXPECT_EQ(tag_only.size(), 16u);
    EXPECT_EQ(push_chunked(magma(key, mgm(nonce, aad)) | int8, from_hex(tag_only), 3), "");

    // the input must contain at least the tag
    CONV_EXCEPTION_TEST(magma(key, mgm(nonce)) | int8, from_hex("a7928069aa10fd"), "insufficient input data");

    // one encrypter - one message
    {
        auto pt = from_hex("ffeeddccbbaa99881122");
        std::vector<unsigned char> out;
        quark_push_iterator it{ int8 | magma(key, mgm(nonce)) / int8, std::back_inserter(out) };
        it << std::span{ pt };
        it.finish();
        EXPECT_THROW_PREFIX(it << std::span{ pt }, "MGM: nonce reuse");
        EXPECT_THROW_PREFIX(it.finish(), "MGM: nonce reuse");

        std::span<const unsigned char> in{ pt };
        quark_pull_iterator pit{ int8 | magma(key, mgm(nonce)) / int8, in };
        EXPECT_EQ((*pit).size(), 8u);
        pit.reset(in);
        EXPECT_THROW_PREFIX(*pit, "MGM: nonce reuse");
    }

    // RFC 9058 A.1: Kuznyechik
    const mgm_vector kvectors[] = {
        { "8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef", "1122334455667700ffeeddccbbaa9988",
          "0202020202020202010101010101010104040404040404040303030303030303ea0505050505050505",
          "1122334455667700ffeeddccbbaa998800112233445566778899aabbcceeff0a112233445566778899aabbcceeff0a002233445566778899aabbcceeff0a0011"
          "aabbcc",
          "a9757b8147956e9055b8a33de89f42fc8075d2212bf9fd5bd3f7069aadc16b39497ab15915a6ba85936b5d0ea9f6851cc60c14d4d3f883d0ab94420695c76deb"
          "2c7552",
          "cf5d656f40c34f5c46e8bb0e29fcdb4c" },
        { "99aabbccddeeff0011223344556677fedcba98765432100123456789abcdef88", "1122334455667700ffeeddccbbaa9988",
          "01010101010101010101010101010101", "", "", "7901e9ea2085cd247ed249695f9f8a85" },
    };
    for (auto const& v : kvectors) {
        auto key = from_hex(v.key);
        auto nonce = from_hex(v.nonce);
        auto aad = from_hex(v.aad);
        std::string ct_tag = std::string{ v.ct } + std::string{ v.tag };
        SCOPED_TRACE(ct_tag);

        DATAFORGE_TEST(base16l | int8 | kuznyechik(key, mgm(nonce, aad)) / int8 | base16l, v.pt, ct_tag);
        DATAFORGE_TEST(base16l | int8 / kuznyechik(key, mgm(nonce, aad)) | int8 | base16l, ct_tag, v.pt);

        auto pt = from_hex(v.pt);
        auto ct = from_hex(ct_tag);
        for (size_t chunk : { 1, 7, 15, 16, 17, 100 }) {
            EXPECT_EQ(push_chunked(int8 | kuznyechik(key, mgm(nonce, aad)) / int8, pt, chunk), ct_tag) << "chunk " << chunk;
            EXPECT_EQ(push_chunked(kuznyechik(key, mgm(nonce, aad)) | int8, ct, chunk), std::string{ v.pt }) << "chunk " << chunk;
        }
        std::vector<unsigned char> bad = ct;
        bad.back() ^= 0x80;
        CONV_PUSH_EXCEPTION_TEST(kuznyechik(key, mgm(nonce, aad)) | int8, bad, "authentication failed");
    }
}

// STB 34.101.31, belt-mac (A.17) and belt-dwp (A.19, A.20); the test data are slices of the S-box table H
void belt_aead_test()
{
    auto H = [](size_t first, size_t count) {
        return std::vector<unsigned char>(belt_detail::H + first, belt_detail::H + first + count);
    };

    // ---- belt-mac
    {
        auto key = H(128, 32);
        auto m13 = H(0, 13);  // incomplete last block
        auto m48 = H(0, 48);  // complete last block
        DATAFORGE_TEST(int8 | belt_mac(key) | base16u, m13, "7260DA60138F96C9"sv);
        DATAFORGE_TEST(int8 | belt_mac(key) | base16u, m48, "2DAB59771B4B16D0"sv);
        for (size_t chunk : { 1, 5, 15, 16, 17, 27, 32, 100 }) {
            EXPECT_EQ(push_chunked(int8 | belt_mac(key), m48, chunk), "2dab59771b4b16d0") << "chunk " << chunk;
            EXPECT_EQ(push_chunked(int8 | belt_mac(key), m13, chunk), "7260da60138f96c9") << "chunk " << chunk;
        }
        // the converter can be reused after finish()
        {
            std::vector<unsigned char> out;
            quark_push_iterator it{ int8 | belt_mac(key), std::back_inserter(out) };
            it << std::span{ m13 };
            it.finish();
            it << std::span{ m48 };
            it.finish();
            EXPECT_EQ(to_hex(out), "7260da60138f96c92dab59771b4b16d0");
        }
        // the empty message has a MAC too; different lengths give different MACs
        std::string mac_empty = push_chunked(int8 | belt_mac(key), {}, 1);
        EXPECT_EQ(mac_empty.size(), 16u);
        auto m16 = H(0, 16), m17 = H(0, 17);
        EXPECT_NE(push_chunked(int8 | belt_mac(key), m16, 16), push_chunked(int8 | belt_mac(key), m17, 17));
        EXPECT_NE(push_chunked(int8 | belt_mac(key), m16, 16), mac_empty);

        CONV_EXCEPTION_TEST(int8 | belt_mac(H(0, 20)), ""sv, "belt-mac: wrong key size");
    }

    // ---- belt-dwp
    {
        auto key = H(128, 32);
        auto iv = H(192, 16);
        auto aad = H(16, 32);
        auto pt = H(0, 16);
        DATAFORGE_TEST(int8 | belt(key, dwp(iv, aad)) / int8 | base16u, pt, "52C9AF96FF50F64435FC43DEF56BD7973B2E0AEB2B91854B"sv);
        DATAFORGE_TEST(base16u | int8 / belt(key, dwp(iv, aad)) | int8, "52C9AF96FF50F64435FC43DEF56BD7973B2E0AEB2B91854B"sv, pt);

        auto key2 = H(160, 32);
        auto iv2 = H(208, 16);
        auto aad2 = H(80, 32);
        auto ct2 = H(64, 16);
        auto ct2_tag = ct2;
        auto tag2 = from_hex("6a2c2c94c4150dc0");
        ct2_tag.insert(ct2_tag.end(), tag2.begin(), tag2.end());
        DATAFORGE_TEST(base16u | int8 | belt(key2, dwp(iv2, aad2)) / int8 | base16l, "DF181ED008A20F43DCBBB93650DAD34B"sv, to_hex(ct2_tag));
        DATAFORGE_TEST(belt(key2, dwp(iv2, aad2)) | int8 | base16u, ct2_tag, "DF181ED008A20F43DCBBB93650DAD34B"sv);

        // the ciphertext is belt-ctr with the same key and IV
        auto msg = H(0, 77);
        std::string ct = push_chunked(int8 | belt(key, dwp(iv, aad)) / int8, msg, msg.size());
        ASSERT_EQ(ct.size(), (msg.size() + 8) * 2);
        EXPECT_EQ(push_chunked(int8 | belt(key, ctr(iv)) / int8, msg, msg.size()), ct.substr(0, msg.size() * 2));

        auto ctb = from_hex(ct);
        for (size_t chunk : { 1, 3, 8, 15, 16, 17, 24, 25, 100 }) {
            EXPECT_EQ(push_chunked(int8 | belt(key, dwp(iv, aad)) / int8, msg, chunk), ct) << "chunk " << chunk;
            EXPECT_EQ(push_chunked(belt(key, dwp(iv, aad)) | int8, ctb, chunk), to_hex(msg)) << "chunk " << chunk;
        }

        // empty message, empty associated data
        std::string tag_only = push_chunked(int8 | belt(key, dwp(iv)) / int8, {}, 1);
        EXPECT_EQ(tag_only.size(), 16u);
        EXPECT_EQ(push_chunked(belt(key, dwp(iv)) | int8, from_hex(tag_only), 1), "");

        std::vector<unsigned char> bad = ctb;
        bad[3] ^= 1;
        CONV_PUSH_EXCEPTION_TEST(belt(key, dwp(iv, aad)) | int8, bad, "authentication failed");
        pull_expect_error(belt(key, dwp(iv, aad)) | int8, bad, "authentication failed");
        bad = ctb;
        bad.back() ^= 0x80;
        CONV_PUSH_EXCEPTION_TEST(belt(key, dwp(iv, aad)) | int8, bad, "authentication failed");
        CONV_PUSH_EXCEPTION_TEST(belt(key, dwp(iv, H(16, 31))) | int8, ctb, "authentication failed");
        CONV_PUSH_EXCEPTION_TEST(belt(key, dwp(H(193, 16), aad)) | int8, ctb, "authentication failed");

        CONV_EXCEPTION_TEST(belt(key, dwp(iv)) | int8, from_hex("3b2e0aeb2b9185"), "insufficient input data");
        CONV_EXCEPTION_TEST(int8 | belt(key, dwp(H(192, 12))) / int8, "a"sv, "belt-dwp: wrong IV size");

        // one encrypter - one message
        std::vector<unsigned char> out;
        quark_push_iterator it{ int8 | belt(key, dwp(iv)) / int8, std::back_inserter(out) };
        it << std::span{ msg };
        it.finish();
        EXPECT_THROW_PREFIX(it << std::span{ msg }, "belt-dwp: IV reuse");
    }
}

// STB 34.101.31: belt-che (A.19-2, A.20-2), key expansion (A.27), belt-krp (A.28), belt-wbl (A.6, A.7),
// belt-kwp (A.21, A.22), belt-bde and belt-sde (A.24, A.25); the test data are slices of the S-box table H
void belt_ext_test()
{
    auto H = [](size_t first, size_t count) {
        return std::vector<unsigned char>(belt_detail::H + first, belt_detail::H + first + count);
    };
    auto cat = [](std::vector<unsigned char> a, std::vector<unsigned char> const& b) {
        a.insert(a.end(), b.begin(), b.end());
        return a;
    };
    auto key1 = H(128, 32), key2 = H(160, 32);
    auto iv1 = H(192, 16), iv2 = H(208, 16);

    // ---- belt-che
    {
        auto aad = H(16, 32);
        auto pt = H(0, 15);
        DATAFORGE_TEST(int8 | belt(key1, che(iv1, aad)) / int8 | base16u, pt, "BF3DAEAF5D18D2BCC30EA62D2E70A4548622B844123FF7"sv);
        DATAFORGE_TEST(base16u | int8 / belt(key1, che(iv1, aad)) | int8, "BF3DAEAF5D18D2BCC30EA62D2E70A4548622B844123FF7"sv, pt);

        auto ct_tag = cat(H(64, 20), from_hex("7d9d4f59d40d197d"));
        DATAFORGE_TEST(belt(key2, che(iv2, H(80, 32))) | int8 | base16u, ct_tag, "2BABF43EB37B5398A9068F31A3C758B762F44AA9"sv);
        DATAFORGE_TEST(base16u | int8 | belt(key2, che(iv2, H(80, 32))) / int8 | base16l, "2BABF43EB37B5398A9068F31A3C758B762F44AA9"sv, to_hex(ct_tag));

        auto msg = H(0, 77);
        std::string ct = push_chunked(int8 | belt(key1, che(iv1, aad)) / int8, msg, msg.size());
        auto ctb = from_hex(ct);
        for (size_t chunk : { 1, 7, 16, 17, 100 }) {
            EXPECT_EQ(push_chunked(int8 | belt(key1, che(iv1, aad)) / int8, msg, chunk), ct) << "chunk " << chunk;
            EXPECT_EQ(push_chunked(belt(key1, che(iv1, aad)) | int8, ctb, chunk), to_hex(msg)) << "chunk " << chunk;
        }
        auto bad = ctb;
        bad[40] ^= 4;
        CONV_PUSH_EXCEPTION_TEST(belt(key1, che(iv1, aad)) | int8, bad, "authentication failed");
        pull_expect_error(belt(key1, che(iv1, aad)) | int8, bad, "authentication failed");
        CONV_EXCEPTION_TEST(int8 | belt(key1, che(H(0, 15))) / int8, "a"sv, "belt-che: wrong IV size");

        std::vector<unsigned char> out;
        quark_push_iterator it{ int8 | belt(key1, che(iv1)) / int8, std::back_inserter(out) };
        it << std::span{ msg };
        it.finish();
        EXPECT_THROW_PREFIX(it << std::span{ msg }, "belt-che: IV reuse");
    }

    // ---- key expansion: a short key works as its 32-byte expansion
    {
        auto pt = H(0, 48);
        auto k16 = H(128, 16);
        auto k24 = H(128, 24);
        auto k16x = cat(k16, k16);                              // A.27-1
        auto k24x = cat(k24, from_hex("4b09a17e8450bf66"));     // A.27-2
        EXPECT_EQ(push_chunked(int8 | belt(k16, ecb(padding_type::none)) / int8, pt, 48),
                  push_chunked(int8 | belt(k16x, ecb(padding_type::none)) / int8, pt, 48));
        EXPECT_EQ(push_chunked(int8 | belt(k24, ecb(padding_type::none)) / int8, pt, 48),
                  push_chunked(int8 | belt(k24x, ecb(padding_type::none)) / int8, pt, 48));
        EXPECT_NE(push_chunked(int8 | belt(k24, ecb(padding_type::none)) / int8, pt, 48),
                  push_chunked(int8 | belt(cat(k24, H(0, 8)), ecb(padding_type::none)) / int8, pt, 48));
        // the same for the new converters, through belt-mac
        EXPECT_EQ(push_chunked(int8 | belt_mac(k24), pt, 48), push_chunked(int8 | belt_mac(k24x), pt, 48));
    }

    // ---- belt-krp
    {
        std::vector<unsigned char> level(12, 0);
        level[0] = 1;
        auto header = H(32, 16);
        EXPECT_EQ(to_hex(belt_krp(key1, 16, level, header)), "6bbbc2336670d31ab83daa90d52c0541");
        EXPECT_EQ(to_hex(belt_krp(key1, 24, level, header)), "9a2532a18cbaf145398d5a95feea6c825b9c197156a00275");
        EXPECT_EQ(to_hex(belt_krp(key1, 32, level, header)), "76e166e6ab21256b6739397b672b879614b81cf05955fc3ab09343a745c48f77");
        EXPECT_THROW_PREFIX(belt_krp(H(0, 16), 24, level, header), "belt-krp: wrong key size");
        EXPECT_THROW_PREFIX(belt_krp(key1, 32, H(0, 11), header), "belt-krp: wrong level size");
    }

    // ---- belt-wbl
    {
        DATAFORGE_TEST(int8 | belt(key1, wbl()) / int8 | base16u, H(0, 48),
            "49A38EE108D6C742E52B774F00A6EF98B106CBD13EA4FB0680323051BC04DF76E487B055C69BCF541176169F1DC9F6C8"sv);
        DATAFORGE_TEST(int8 | belt(key1, wbl()) / int8 | base16u, H(0, 47),
            "F08EF22DCAA06C81FB12721974221CA7AB82C62856FCF2F9FCA006E019A28F16E5821A51F573594625DBAB8F6A5C94"sv);
        DATAFORGE_TEST(belt(key2, wbl()) | int8 | base16u, H(64, 48),
            "92632EE0C21AD9E09A39343E5C07DAA4889B03F2E6847EB152EC99F7A4D9F154B5EF68D8E4A39E567153DE13D72254EE"sv);
        DATAFORGE_TEST(belt(key2, wbl()) | int8 | base16u, H(64, 36),
            "DF3F882230BAAFFC92F05660321172310E3CB2182681EF43102E67175E177BD75E93E4E8"sv);
        for (size_t len = 32; len <= 128; ++len) {
            auto msg = H(0, len);
            std::string ct = push_chunked(int8 | belt(key1, wbl()) / int8, msg, 7);
            EXPECT_EQ(push_chunked(belt(key1, wbl()) | int8, from_hex(ct), 5), to_hex(msg)) << "length " << len;
        }
        CONV_EXCEPTION_TEST(int8 | belt(key1, wbl()) / int8, H(0, 31), "belt-wbl: at least 32 bytes are required");
        CONV_EXCEPTION_TEST(belt(key1, wbl()) | int8, H(0, 31), "belt-wbl: at least 32 bytes are required");
    }

    // ---- belt-kwp
    {
        DATAFORGE_TEST(int8 | belt(key1, kwp(H(32, 16))) / int8 | base16u, H(0, 32),
            "49A38EE108D6C742E52B774F00A6EF98B106CBD13EA4FB0680323051BC04DF76E487B055C69BCF541176169F1DC9F6C8"sv);
        DATAFORGE_TEST(belt(key2, kwp(from_hex("b5ef68d8e4a39e567153de13d72254ee"))) | int8 | base16u, H(64, 48),
            "92632EE0C21AD9E09A39343E5C07DAA4889B03F2E6847EB152EC99F7A4D9F154"sv);
        CONV_EXCEPTION_TEST(belt(key2, kwp(H(32, 16))) | int8, H(64, 48), "belt-kwp: wrong key token");
        CONV_EXCEPTION_TEST(belt(key2, kwp()) | int8, H(64, 48), "belt-kwp: wrong key token");

        auto k = H(0, 24);
        std::string wrapped = push_chunked(int8 | belt(key1, kwp()) / int8, k, 5); // the zero header
        EXPECT_EQ(wrapped.size(), 80u);
        EXPECT_EQ(push_chunked(belt(key1, kwp()) | int8, from_hex(wrapped), 3), to_hex(k));
        CONV_EXCEPTION_TEST(int8 | belt(key1, kwp()) / int8, H(0, 15), "belt-kwp: at least 16 bytes are required");
        CONV_EXCEPTION_TEST(int8 | belt(key1, kwp(H(0, 8))) / int8, H(0, 16), "belt-kwp: wrong header size");
    }

    // ---- belt-bde
    {
        DATAFORGE_TEST(int8 | belt(key1, bde(iv1)) / int8 | base16u, H(0, 48),
            "E9CAB32D879CC50C10378EB07C10F26307257E2DBE2B854CBC9F38282D59D6A77F952001C5D1244F53210A27C216D4BB"sv);
        DATAFORGE_TEST(belt(key2, bde(iv2)) | int8 | base16u, H(64, 48),
            "7041BC226352C706D00EA8EF23CFE46AFAE118577D037FACDC36E4ECC1F6574609F236943FB809E1BEE4A1C686C13ACC"sv);
        for (size_t chunk : { 1, 5, 16, 17, 100 }) {
            EXPECT_EQ(push_chunked(int8 | belt(key1, bde(iv1)) / int8, H(0, 48), chunk),
                "e9cab32d879cc50c10378eb07c10f26307257e2dbe2b854cbc9f38282d59d6a77f952001c5d1244f53210a27c216d4bb") << "chunk " << chunk;
        }
        CONV_PUSH_EXCEPTION_TEST(int8 | belt(key1, bde(iv1)) / int8, H(0, 47), "belt-bde: the length must be a non-zero multiple of 16 bytes");
        pull_expect_error(int8 | belt(key1, bde(iv1)) / int8, H(0, 47), "belt-bde: the length must be a non-zero multiple of 16 bytes");
        CONV_EXCEPTION_TEST(int8 | belt(key1, bde(iv1)) / int8, ""sv, "belt-bde: the length must be a non-zero multiple of 16 bytes");
    }

    // ---- belt-sde
    {
        DATAFORGE_TEST(int8 | belt(key1, sde(iv1)) / int8 | base16u, H(0, 48),
            "1FCBB01852003D60B66024C508608BAA2C21AF1E884CF31154D3077D4643CF2249EB2F5A68E4BA019D90211A81D690D9"sv);
        DATAFORGE_TEST(belt(key2, sde(iv2)) | int8 | base16u, H(64, 48),
            "E9FDF3F788657332E6C46FCF5251B8A6D43543A93E3233837DB1571183A6EF4D7FEB5CDF999E1A3F51A5A3381BEB7FA5"sv);
        CONV_EXCEPTION_TEST(int8 | belt(key1, sde(iv1)) / int8, H(0, 40), "belt-sde: the length must be a multiple of 16, at least 32 bytes");
    }
}

namespace {

template <typename ChainT, typename ET>
std::vector<ET> run_push(ChainT chain, std::vector<ET> const& in, size_t chunk)
{
    std::vector<ET> out;
    quark_push_iterator it{ std::move(chain), std::back_inserter(out) };
    for (size_t pos = 0; pos < in.size(); pos += chunk) {
        it << std::span{ in.data() + pos, (std::min)(chunk, in.size() - pos) };
    }
    it.finish();
    return out;
}

}

// STB 34.101.31-2020, belt-fmt (A.26): key H[128..159], IV H[192..207], digits 0, 1, 2, ...
void belt_fmt_test()
{
    std::vector<unsigned char> key(belt_detail::H + 128, belt_detail::H + 160);
    std::vector<unsigned char> iv(belt_detail::H + 192, belt_detail::H + 208);
    auto digits = [](size_t n, uint_least32_t mod) {
        std::vector<uint16_t> r(n);
        for (size_t i = 0; i < n; ++i) r[i] = static_cast<uint16_t>(i % mod);
        return r;
    };

    struct fmt_vector { uint_least32_t mod; size_t count; std::vector<uint16_t> expected; };
    const fmt_vector vectors[] = {
        { 10, 10, { 6, 9, 3, 4, 7, 7, 0, 3, 5, 2 } },
        { 58, 21, { 7, 4, 6, 21, 49, 55, 24, 23, 22, 50, 27, 39, 24, 24, 17, 32, 57, 43, 26, 5, 29 } },
        { 65536, 17, { 14290, 31359, 58054, 51842, 44653, 34762, 28652, 48929, 6541, 13788, 7784, 46182, 61098, 43056, 3564, 21568, 63878 } },
    };
    for (auto const& v : vectors) {
        SCOPED_TRACE(v.mod);
        auto in = digits(v.count, v.mod);
        DATAFORGE_TEST(int16 | belt(key, fmt(v.mod, iv)) / int16, in, v.expected);
        DATAFORGE_TEST(int16 / belt(key, fmt(v.mod, iv)) | int16, v.expected, in);
    }

    // round trips: every B case (1, 2, wbl) and odd/even lengths
    for (uint_least32_t mod : { 2u, 9u, 10u, 11u, 256u, 257u, 49667u, 65536u }) {
        for (size_t n : { 2, 3, 7, 10, 11, 16, 17, 33, 64, 101, 300, 599, 600 }) {
            auto in = digits(n, mod);
            for (size_t i = 0; i < n; ++i) in[i] = static_cast<uint16_t>((i * 7919 + n) % mod);
            auto enc = run_push(int16 | belt(key, fmt(mod, iv)) / int16, in, 7);
            ASSERT_EQ(enc.size(), n);
            for (auto d : enc) ASSERT_LT(d, mod);
            EXPECT_EQ(run_push(int16 / belt(key, fmt(mod, iv)) | int16, enc, 5), in) << "mod " << mod << ", n " << n;
            if (n == 11) {
                // the IV and the key matter
                EXPECT_NE(run_push(int16 | belt(key, fmt(mod)) / int16, in, n), enc) << "mod " << mod;
            }
        }
    }

    // digits as bytes
    {
        std::vector<unsigned char> in8 = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9 };
        std::vector<unsigned char> expected8 = { 6, 9, 3, 4, 7, 7, 0, 3, 5, 2 };
        DATAFORGE_TEST(int8 | belt(key, fmt(10, iv)) / int8, in8, expected8);
        DATAFORGE_TEST(int8 / belt(key, fmt(10, iv)) | int8, expected8, in8);
    }

    // errors
    CONV_EXCEPTION_TEST(int16 | belt(key, fmt(10, iv)) / int16, std::vector<uint16_t>{ 1 }, "belt-fmt: the string must have from 2 to 600 digits");
    CONV_PUSH_EXCEPTION_TEST(int16 | belt(key, fmt(10, iv)) / int16, digits(601, 10), "belt-fmt: the string must have from 2 to 600 digits");
    CONV_EXCEPTION_TEST(int16 | belt(key, fmt(10, iv)) / int16, (std::vector<uint16_t>{ 1, 10 }), "belt-fmt: a digit is out of range");
    CONV_EXCEPTION_TEST(int16 | belt(key, fmt(1)) / int16, digits(4, 2), "belt-fmt: mod must be from 2 to 65536");
    CONV_EXCEPTION_TEST(int16 | belt(key, fmt(65537)) / int16, digits(4, 2), "belt-fmt: mod must be from 2 to 65536");
    CONV_EXCEPTION_TEST(int8 | belt(key, fmt(257)) / int8, (std::vector<unsigned char>{ 1, 2 }), "belt-fmt: mod does not fit the element type");
    CONV_EXCEPTION_TEST(int16 | belt(key, fmt(10, std::vector<unsigned char>(8))) / int16, digits(4, 10), "belt-fmt: wrong IV size");
}

// the mode objects build the same quarks as the old (cipher_mode_type, iv, padding) arguments
void cipher_mode_objects_test()
{
    auto example0 = "The quick brown fox jumps over the lazy dog."sv;
    auto key128 = "123456789abcdef0"_bs;
    std::vector<uint8_t> iv(16, 0x31);

    DATAFORGE_TEST(int8 | aes(128, key128, ecb(padding_type::pkcs)) / int8 | base16u, example0,
        "375CC68B56C49292847046AC5BAA10BE0B6DBA6C6E934BC7758ECAD6FB365070835D737344930915348D143F036B0B7A"sv);
    DATAFORGE_TEST(int8 | aes(128, key128, cbc(iv, padding_type::pkcs)) / int8 | base16u, example0,
        "A5D4B09435E308DF4CDEE63AC7A8E66FFEB0A3573A2B031C8F9584ED55DE42006CC8682F65EF603F96502B44B2119886"sv);
    DATAFORGE_TEST(base16u | int8 / aes(128, key128, cbc(iv, padding_type::pkcs)) | int8,
        "A5D4B09435E308DF4CDEE63AC7A8E66FFEB0A3573A2B031C8F9584ED55DE42006CC8682F65EF603F96502B44B2119886"sv, example0);

    // the same result for both forms, every mode, several ciphers
    auto key64 = "12345678"_bs;
    std::vector<uint8_t> iv8(8, 0x31);
    auto same = [&](auto const& a, auto const& b, std::string const& descr) {
        auto in = std::span{ reinterpret_cast<const unsigned char*>(example0.data()), example0.size() };
        EXPECT_EQ(push_chunked(int8 | a / int8, in, 5), push_chunked(int8 | b / int8, in, 7)) << descr;
    };
    same(aes(128, key128, pcbc(iv, padding_type::pkcs)), aes(128, key128, cipher_mode_type::PCBC, iv, padding_type::pkcs), "aes pcbc");
    same(aes(128, key128, cfb(iv)), aes(128, key128, cipher_mode_type::CFB, iv, padding_type::none), "aes cfb");
    same(aes(128, key128, ofb(iv)), aes(128, key128, cipher_mode_type::OFB, iv, padding_type::none), "aes ofb");
    same(aes(128, key128, ctr(iv)), aes(128, key128, cipher_mode_type::CTR, iv, padding_type::none), "aes ctr");
    same(belt(key128, ctr(iv)), belt(key128, cipher_mode_type::CTR, iv, padding_type::none), "belt ctr");
    same(blowfish(true, key64, cbc(iv8)), blowfish(true, key64, cipher_mode_type::CBC, iv8), "blowfish cbc");
    same(rc2(key64, cbc(iv8)), rc2(key64, cipher_mode_type::CBC, iv8), "rc2 cbc");
    same(des(1, key64, cbc(iv8)), des_qrk(1, key64, cipher_mode_type::CBC, iv8), "des cbc");
    same(rc5<32>(12, key64, cbc(iv8)), rc5_qrk<32>(12, key64, cipher_mode_type::CBC, iv8, padding_type::zero), "rc5 cbc");
    same(rc6<32>(20, key128, cbc(iv)), rc6_qrk<32>(20, key128, cipher_mode_type::CBC, iv, padding_type::zero), "rc6 cbc");
    std::vector<unsigned char> mkey(32, 0x5a);
    same(magma(mkey, cbc(iv8)), magma(mkey, cipher_mode_type::CBC, iv8), "magma cbc");
    same(kuznyechik(mkey, ctr(iv)), kuznyechik(mkey, cipher_mode_type::CTR, iv, padding_type::none), "kuznyechik ctr");
}

}

#endif // DATAFORGE_TEST_FULL_SUITE
