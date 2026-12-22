/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#include "test_common.hpp"

#include "dataforge/base_xx/base.hpp"
#include "dataforge/base_xx/base16.hpp"
#include "dataforge/base_xx/base32.hpp"
#include "dataforge/base_xx/base58.hpp"
#include "dataforge/base_xx/base64.hpp"
#include "dataforge/base_xx/ascii85.hpp"
#include "dataforge/base_xx/z85.hpp"

#include "dataforge/basic/buffer.hpp"

#if DATAFORGE_TEST_FULL_SUITE

namespace dataforge {

///////////////
struct base32_encode_test_set
{
    const char* testtext[5] = { "foo", "foob", "fooba", "foobar", "foobars" };
    const char* expresults[5] = { "MZXW6===", "MZXW6YQ=", "MZXW6YTB", "MZXW6YTBOI======", "MZXW6YTBOJZQ====" };
};

struct base32_decode_test_set
{
    const char* testtext[5] = { "MZXW6===", "MZXW6YQ=", "MZXW6YTB", "MZXW6YTBOI======", "MZXW6YTBOJZQ====" };
    const char* expresults[5] = { "foo", "foob", "fooba", "foobar", "foobars" };
};

///////////////
struct base32hex_encode_test_set
{
    const char* testtext[7] = { "", "f", "fo", "foo", "foob", "fooba", "foobar" };
    const char* expresults[7] = { "", "CO======", "CPNG====", "CPNMU===", "CPNMUOG=", "CPNMUOJ1", "CPNMUOJ1E8======" };
};

struct base32hex_decode_test_set
{
    const char* testtext[7] = { "", "CO======", "CPNG====", "CPNMU===", "CPNMUOG=", "CPNMUOJ1", "CPNMUOJ1E8======" };
    const char* expresults[7] = { "", "f", "fo", "foo", "foob", "fooba", "foobar" };
};

///////////////
struct base32cf_encode_test_set
{
    const char* testtext[7] = { "", "f", "fo", "foo", "foob", "fooba", "foobar" };
    const char* expresults[7] = { "", "CR", "CSQG", "CSQPY", "CSQPYRG", "CSQPYRK1", "CSQPYRK1E8" };
};

struct base32cf_decode_test_set
{
    const char* testtext[7] = { "", "CR", "CSQG", "CSQPY", "CSQPYRG", "CS-QP-YR-K1", "CSQPY-RK1E-8" };
    const char* expresults[7] = { "", "f", "fo", "foo", "foob", "fooba", "foobar" };
};

///////////////
struct zbase32_encode_test_set
{
    const char* testtext[7] = { "", "f", "fo", "foo", "foob", "fooba", "foobar" };
    const char* expresults[7] = { "", "ca", "c3zo", "c3zs6", "c3zs6ao", "c3zs6aub", "c3zs6aubqe" };
};

struct zbase32_decode_test_set
{
    const char* testtext[7] = { "", "ca", "c3zo", "c3zs6", "c3zs6ao", "c3zs6aub", "c3zs6aubqe" };
    const char* expresults[7] = { "", "f", "fo", "foo", "foob", "fooba", "foobar" };
};

///////////////

struct base64_encode_test_set
{
    const char* testtext[4] = { "12345678", "123456789", "123456789a", "123456789ab" };
    const char* expresults[4] = { "MTIzNDU2Nzg=", "MTIzNDU2Nzg5", "MTIzNDU2Nzg5YQ==", "MTIzNDU2Nzg5YWI=" };
};

struct base64_decode_test_set
{
    const char* testtext[4] = { "MTIzNDU2Nzg=", "MTIzNDU2Nzg5", "MTIzNDU2Nzg5YQ==", "MTIzNDU2Nzg5YWI=" };
    const char* expresults[4] = { "12345678", "123456789", "123456789a", "123456789ab" };
};

///////////////

struct ascii85_encode_test_set
{
    //const char* testtext[1] = { "D" };
    //const char* expresults[1] = { "6i" };
    const char* testtext[6] = { "!", "!2", "!2Z", "!2Z0", "R!2Z0", "R!2Z    X" };
    const char* expresults[6] = { "+T", "+Yj", "+Ym4", "+Ym4T", ";B[f!0E", ";B[f!+<VdL=9" };
};

struct ascii85_decode_test_set
{
    const char* testtext[6] = { "+T", "+Yj", "+Ym4", "+Ym4T", ";B[f!0E", ";B[f!+<VdL=9" };
    const char* expresults[6] = { "!", "!2", "!2Z", "!2Z0", "R!2Z0", "R!2Z    X" };
};

struct z85_encode_test_set
{
    //const char* testtext[1] = { "\xd0\xa0\xd0\xa1" };
    //const char* expresults[1] = { "^4F:V" };
    const char* testtext[7] = { "\xd0\xa0\xd0\xa1", "!", "!2", "!2Z", "!2Z0", "R!2Z0", "R!2Z    X" };
    const char* expresults[7] = { "^4F:V", "aP", "aU<", "aU)j", "aU)jP", "qxW/0fA", "qxW/0arR^Hso" };
};

struct z85_decode_test_set
{
    //const char* testtext[1] = { "^4F:V" }; 
    //const char* expresults[1] = { "\xd0\xa0\xd0\xa1" };
    const char* testtext[7] = { "^4F:V", "aP", "aU<", "aU)j", "aU)jP", "qxW/0fA", "qxW/0arR^Hso" };
    const char* expresults[7] = { "\xd0\xa0\xd0\xa1", "!", "!2", "!2Z", "!2Z0", "R!2Z0", "R!2Z    X" };
};

/*

}

#include <sstream>
#include <vector>
#include <iostream>
#include "dataforge/group.hpp"

namespace dataforge {

void matrix_builder()
{
    using namespace dataforge;
    const char* alphabet = base32_detail::z_alphabet;

    std::vector<uint8_t> matrix;
    matrix.resize(256, 0xff);
    for (uint8_t i = 0; i < 32; ++i) {
        matrix[alphabet[i]] = i;
    }

    std::ostringstream rss;
    auto cvt_it = quark_push_iterator(
        int8 | base16l / int8 | grouped_chars(2, "0x"_bs, ""_bs, ", "_bs, 16), std::ostreambuf_iterator(rss));
    *cvt_it = std::span{ matrix };
    cvt_it.flush();
    std::cout << rss.str() << "\n";
}

*/


void generic_base_test()
{
    //const char alphabet36[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    const char alphabet36[] = "0123456789abcdefghijklmnopqrstuvwxyz";

    const unsigned char in_36_0[] = { 0xff, 0xee };
    std::string strval_36_0 = "1ejy";
    DATAFORGE_TEST(int8 | base(std::span{ alphabet36, 36 }), in_36_0, strval_36_0);
    DATAFORGE_TEST(base(std::span{ alphabet36, 36 }) | int8, strval_36_0, std::span{ in_36_0 });
}

void base16_test()
{
    std::string in0 = "0123456789aAbBcCdDeEfF";
    const unsigned char res0[] = { 0x01, 0x23, 0x45, 0x67, 0x89, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff };
    DATAFORGE_TEST(base16l | int8, in0, std::span{ res0 });
    DATAFORGE_TEST(int8 | base16l, res0, std::string("0123456789aabbccddeeff"));
    DATAFORGE_TEST(int8 | base16u, res0, std::string("0123456789AABBCCDDEEFF"));
}

void base32_test()
{
    DATAFORGE_TEST_SET(int8 | base32, base32_encode_test_set{});
    DATAFORGE_TEST_SET(base32 | int8, base32_decode_test_set{});
    DATAFORGE_TEST_SET(int8 | base32hex, base32hex_encode_test_set{});
    DATAFORGE_TEST_SET(base32hex | int8, base32hex_decode_test_set{});
    DATAFORGE_TEST_SET(int8 | base32cf, base32cf_encode_test_set{});
    DATAFORGE_TEST_SET(base32cf | int8, base32cf_decode_test_set{});
    DATAFORGE_TEST_SET(int8 | zbase32, zbase32_encode_test_set{});
    DATAFORGE_TEST_SET(zbase32 | int8, zbase32_decode_test_set{});
}

void base58_test()
{
    const unsigned char in[] = { 58 };
    std::string strval = "21";
    DATAFORGE_TEST(int8 | base58<false>(base58_type::BITCOIN), in, strval);
    DATAFORGE_TEST(base58(base58_type::BITCOIN) | int8, strval, std::span{ in });

    std::vector<char> result;
    auto pconv = dynamic_push_converter<uint8_t> { int8 | base58<false>(base58_type::BITCOIN) / int8 | buffer<uint8_t>(65536), std::back_inserter(result) };
    pconv.push(in[0]);
    pconv.finish();
    EXPECT_TRUE(equal_to(result, strval)) << "ERROR";

    const unsigned char in0[] = { 0, 'C', 'a', 't', 'C', 'a' };
    std::string strval0 = "18bv6TtL";
    DATAFORGE_TEST(int8 | base58(base58_type::BITCOIN), in0, strval0);
    DATAFORGE_TEST(base58(base58_type::BITCOIN) | int8, strval0, std::span{ in0 });

    std::string strval1 = "StV1DL6CwTryKyV";
    std::string in1 = "hello world";
    DATAFORGE_TEST(int8 | base58(base58_type::BITCOIN), in1, strval1);
    DATAFORGE_TEST(base58(base58_type::BITCOIN) | int8, strval1, std::span{ in1 });
    

    std::string strval2 = "16ftSEQ4ctQFDtVZiUBusQUjRrGhM3JYwe";
    const unsigned char in2[] = { 0x00, 0x3e, 0x33, 0x5f, 0x0a, 0xb2, 0x09, 0xa2, 0x24, 0x9f, 0xb6, 0x4b, 0xad, 0xf3, 0xc1, 0xe4, 0xb0, 0xa8, 0xc8, 0xea, 0x70, 0x11, 0x7e, 0xd3, 0x85 };
    const unsigned char in2_c[] = { 0x00, 0x3e, 0x33, 0x5f, 0x0a, 0xb2, 0x09, 0xa2, 0x24, 0x9f, 0xb6, 0x4b, 0xad, 0xf3, 0xc1, 0xe4, 0xb0, 0xa8, 0xc8, 0xea, 0x70 };
    DATAFORGE_TEST(int8 | base58(base58_type::BITCOIN), in2, strval2);
    DATAFORGE_TEST(base58(base58_type::BITCOIN) | int8, strval2, std::span{ in2 });
    DATAFORGE_TEST(base58check(base58_type::BITCOIN) | int8, strval2, std::span{ in2_c });
    DATAFORGE_TEST(int8 | base58check(base58_type::BITCOIN), in2_c, strval2);

    std::string in3 = "hello world";
    std::string strval3 = "3vQB7B6MrGQZaxCuFg4oh";
    DATAFORGE_TEST(int8 | base58check(base58_type::BITCOIN), in3, strval3);
    DATAFORGE_TEST(base58check(base58_type::BITCOIN) | int8, strval3, std::span{ in3 });

    std::string strval4_gmp = "1LDlk6QWOejX6rPrJ";
    std::string strval4_bitcoin = "2NEpo7TZRhna7vSvL";
    std::string in4 = "Hello world!";
    DATAFORGE_TEST(int8 | base58(base58_type::GMP), in4, strval4_gmp);
    DATAFORGE_TEST(base58(base58_type::GMP) | int8, strval4_gmp, std::span{ in4 });
    DATAFORGE_TEST(int8 | base58(base58_type::BITCOIN), in4, strval4_bitcoin);
    DATAFORGE_TEST(base58(base58_type::BITCOIN) | int8, strval4_bitcoin, std::span{ in4 });
}

void base64_test()
{
    DATAFORGE_TEST_SET(int8 | base64, base64_encode_test_set{});
    DATAFORGE_TEST_SET(base64f('=') | int8, base64_decode_test_set{});
}

void ascii85_test()
{
    DATAFORGE_TEST_SET(int8 | ascii85, ascii85_encode_test_set{});
    DATAFORGE_TEST_SET(ascii85 | int8, ascii85_decode_test_set{});
}

void z85_test()
{
    DATAFORGE_TEST_SET(int8 | z85, z85_encode_test_set{});
    DATAFORGE_TEST_SET(z85 | int8, z85_decode_test_set{});
}

// the pull model of the text encodings: long inputs (more than one portion of buffered_puller), the
// encoder and the decoder in one chain, and the errors
void base_xx_pull_test()
{
    std::vector<unsigned char> data(10000);
    for (size_t i = 0; i < data.size(); ++i) data[i] = static_cast<unsigned char>((i * 7919) >> 3);
    data[0] = data[1] = 0; // leading zeros: base58 writes them as the first character of the alphabet

    auto pull_all = [](auto chain, auto const& input) {
        std::vector<unsigned char> r;
        quark_pull_iterator it{ std::move(chain), input };
        for (auto sp = *it; !sp.empty(); sp = *++it) r.insert(r.end(), sp.begin(), sp.end());
        return r;
    };
    auto push_all = [](auto chain, auto const& input) {
        std::vector<unsigned char> r;
        quark_push_iterator it{ std::move(chain), std::back_inserter(r) };
        it << std::span{ input };
        it.finish();
        return r;
    };
    EXPECT_EQ(pull_all(int8 | base32 | int8, data), data);
    EXPECT_EQ(pull_all(int8 | zbase32 | int8, data), data);
    EXPECT_EQ(pull_all(int8 | ascii85 | int8, data), data);
    EXPECT_EQ(pull_all(int8 | z85 | int8, data), data);
    EXPECT_EQ(pull_all(int8 | base58(base58_type::BITCOIN) | int8, data), data);
    EXPECT_EQ(pull_all(int8 | base58check(base58_type::BITCOIN) | int8, data), data);
    EXPECT_EQ(pull_all(int8 | base32, data), push_all(int8 | base32, data));
    EXPECT_EQ(pull_all(int8 | base58(base58_type::BITCOIN), data), push_all(int8 | base58(base58_type::BITCOIN), data));

    // base64 as mail, PEM files and URLs have it: spaces and line breaks, the URL-safe digits, no padding
    const std::string foobar = "foobar", foob = "foob";
    for (char const* text : { "Zm9vYmFy", "Zm9v\r\nYmFy\r\n", " Z m\t9vY\nmFy", "Zm9v\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\nYmFy" }) {
        DATAFORGE_TEST(base64 | int8, std::string(text), foobar);
    }
    for (char const* text : { "Zm9vYg==", "Zm9vYg", "Zm9vYg=\n=\n", "Zm9vYg\n" }) {
        DATAFORGE_TEST(base64 | int8, std::string(text), foob);
    }
    DATAFORGE_TEST(base64 | int8, std::string("Zg==Zg=="), std::string("ff")); // two texts joined
    DATAFORGE_TEST(base64 | int8, std::string("+/+/-_-_"), std::string("\xfb\xff\xbf\xfb\xff\xbf"));
    DATAFORGE_TEST(base64f('*') | int8, std::string("Zg**"), std::string("f"));

    // ascii85 in its marks, the largest group and the largest last ones
    const std::string hello = "Hello World!";
    for (char const* text : { "87cURD]i,\"Ebo80", "<~87cURD]i,\"Ebo80~>", "87cURD]i,\"Ebo80~>", "<~87cURD]i,\"Ebo80", " < ~87cUR\r\nD]i,\"Ebo80~\n> \n" }) {
        DATAFORGE_TEST(ascii85 | int8, std::string(text), hello);
    }
    EXPECT_TRUE(push_all(ascii85 | int8, std::string("<~~>")).empty());
    EXPECT_EQ(push_all(ascii85 | int8, std::string("<~z~>")), std::vector<unsigned char>(4));
    for (size_t n = 1; n <= 8; ++n) {
        const std::vector<unsigned char> ff(n, 0xff);
        EXPECT_EQ(push_all(ascii85 | int8, push_all(int8 | ascii85, ff)), ff) << n;
        EXPECT_EQ(push_all(z85 | int8, push_all(int8 | z85, ff)), ff) << n;
    }
    // every first digit, '<' too, starts a text without the marks
    for (int i = 0; i < 256; ++i) {
        const std::vector<unsigned char> d{ static_cast<unsigned char>(i), 1, 2, 3, 4 };
        EXPECT_EQ(push_all(ascii85 | int8, push_all(int8 | ascii85, d)), d) << i;
    }

    // errors, in both models
    // (the pull reads to the end: base64 gives a byte at a time, so the first portion may precede the error)
    auto expect_error = [&pull_all](auto const& chain, std::string const& text, char const* message) {
        CONV_PUSH_EXCEPTION_TEST(chain, text, message);
        try {
            pull_all(chain, text);
            ADD_FAILURE() << "pull of \"" << text << "\": an error was expected";
        } catch (std::exception const& e) {
            EXPECT_STREQ(e.what(), message) << text;
        }
    };
    expect_error(base64 | int8, "Zm9v!", "unexpected character");
    expect_error(base64 | int8, "=Zg=", "unexpected character");
    expect_error(base64 | int8, "A===", "unexpected character");
    expect_error(base64 | int8, "Zg=v", "unexpected character");
    expect_error(base64 | int8, "Zg===", "unexpected character");
    expect_error(base64 | int8, "Zg=", "EOF, but the padding character is expected.");
    expect_error(base64 | int8, "Zm9vY", "EOF, but one more base64 character is expected.");
    expect_error(ascii85 | int8, "87cURD~", "EOF, but '>' is expected after '~'");
    expect_error(ascii85 | int8, "87cUR~D", "Unexpected character");
    expect_error(ascii85 | int8, "87cUR~>D", "Unexpected character");
    expect_error(ascii85 | int8, "87cUR<~D]i", "Unexpected character");
    expect_error(ascii85 | int8, "<~<~87cUR", "Unexpected character");
    expect_error(ascii85 | int8, "87cURv", "Unexpected character");
    expect_error(ascii85 | int8, "87z", "Unexpected character");
    expect_error(ascii85 | int8, "y", "Unexpected character");
    expect_error(ascii85 | int8, "uuuuu", "Ascii85 group is out of range");
    expect_error(ascii85 | int8, "s8W-\"", "Ascii85 group is out of range");
    expect_error(ascii85 | int8, "uu", "Ascii85 group is out of range");
    expect_error(ascii85 | int8, "87cURD", "EOF, but one more Ascii85 character is expected");
    expect_error(ascii85 | int8, "<~87cURD~>", "EOF, but one more Ascii85 character is expected");
    expect_error(z85 | int8, "Hello~", "Unexpected character");
    expect_error(z85 | int8, "#####", "Z85 group is out of range");
    expect_error(z85 | int8, "%nSc1", "Z85 group is out of range");
    expect_error(z85 | int8, "##", "Z85 group is out of range");
    expect_error(z85 | int8, "HelloW", "EOF, but one more Z85 character is expected");
    CONV_EXCEPTION_TEST(base32 | int8, std::string("MZXW6!=="), "unexpected character");
    CONV_EXCEPTION_TEST(zbase32 | int8, std::string("yb!"), "unexpected character");
    // Crockford's look-alikes: O o are 0, I i L l are 1; U is no digit
    EXPECT_EQ(push_all(base32cf | int8, std::string("0O1IL0o1il")), push_all(base32cf | int8, std::string("0011100111")));
    CONV_EXCEPTION_TEST(base32cf | int8, std::string("CU"), "unexpected character");
    CONV_EXCEPTION_TEST(base16u | int8, std::string("0G"), "unexpected character");
    CONV_PUSH_EXCEPTION_TEST(base16u | int8, std::string("012"), "unfinished base16 sequence");
    static const char alphabet3[] = { 'a', 'b', 'c' };
    CONV_EXCEPTION_TEST(base(std::span{ alphabet3, 3 }) | int8, std::string("abd"), "wrong character");
    CONV_EXCEPTION_TEST(z85 | int8, std::string("HelloWorld~"), "Unexpected character");
    CONV_EXCEPTION_TEST(base58(base58_type::BITCOIN) | int8, std::string("3mJr0"), "wrong character");
    std::string bad = "3vQB7B6MrGQZaxCuFg4oh"; // base58check of "hello world" with the last character changed
    bad.back() = 'i';
    CONV_EXCEPTION_TEST(base58check(base58_type::BITCOIN) | int8, bad, "base58 check error");
}

// `be` / `le` followed by a text encoding of bytes: the encoding of the big / little-endian bytes
void endian_encoding_test()
{
    const std::vector<uint16_t> v16 = { 1, 2, 3, 1000 };
    DATAFORGE_TEST(int16 | be | base64, v16, std::string("AAEAAgADA+g="));
    DATAFORGE_TEST(int16 | le | base64, v16, std::string("AQACAAMA6AM="));
    DATAFORGE_TEST(base64 | be | int16, std::string("AAEAAgADA+g="), v16);
    DATAFORGE_TEST(base64 | le | int16, std::string("AQACAAMA6AM="), v16);

    const std::vector<uint32_t> v32 = { 0x01020304, 0xa0b0c0d0 };
    DATAFORGE_TEST(int32 | be | base16u, v32, std::string("01020304A0B0C0D0"));
    DATAFORGE_TEST(int32 | le | base16l, v32, std::string("04030201d0c0b0a0"));
    DATAFORGE_TEST(base16l | le | int32, std::string("04030201d0c0b0a0"), v32);

    // the same as the encoding of the bytes
    const unsigned char be32[] = { 0x01, 0x02, 0x03, 0x04, 0xa0, 0xb0, 0xc0, 0xd0 };
    const unsigned char le32[] = { 0x04, 0x03, 0x02, 0x01, 0xd0, 0xc0, 0xb0, 0xa0 };
    auto encode = [](auto chain, auto const& input) {
        std::string r;
        quark_push_iterator it{ std::move(chain), std::back_inserter(r) };
        it << std::span{ input };
        it.finish();
        return r;
    };
    EXPECT_EQ(encode(int32 | be | base32, v32), encode(int8 | base32, be32));
    EXPECT_EQ(encode(int32 | le | base32hex, v32), encode(int8 | base32hex, le32));
    EXPECT_EQ(encode(int32 | be | base58(base58_type::BITCOIN), v32), encode(int8 | base58(base58_type::BITCOIN), be32));
    EXPECT_EQ(encode(int32 | be | ascii85, v32), encode(int8 | ascii85, be32));
    EXPECT_EQ(encode(int32 | le | z85, v32), encode(int8 | z85, le32));

    // and back
    auto decode = [](auto chain, std::string const& text) {
        std::vector<uint32_t> r;
        quark_push_iterator it{ std::move(chain), std::back_inserter(r) };
        it << text;
        it.finish();
        return r;
    };
    EXPECT_EQ(decode(base32 | be | int32, encode(int8 | base32, be32)), v32);
    EXPECT_EQ(decode(base58(base58_type::BITCOIN) | be | int32, encode(int8 | base58(base58_type::BITCOIN), be32)), v32);
    EXPECT_EQ(decode(ascii85 | be | int32, encode(int8 | ascii85, be32)), v32);
    EXPECT_EQ(decode(z85 | le | int32, encode(int8 | z85, le32)), v32);

    // the pull model, both directions
    DATAFORGE_TEST(int32 | be | base32, v32, encode(int8 | base32, be32));
    DATAFORGE_TEST(base32 | be | int32, encode(int8 | base32, be32), v32);
    DATAFORGE_TEST(int32 | le | base32hex, v32, encode(int8 | base32hex, le32));
    DATAFORGE_TEST(base32hex | le | int32, encode(int8 | base32hex, le32), v32);
    DATAFORGE_TEST(int32 | be | base58(base58_type::BITCOIN), v32, encode(int8 | base58(base58_type::BITCOIN), be32));
    DATAFORGE_TEST(base58(base58_type::BITCOIN) | be | int32, encode(int8 | base58(base58_type::BITCOIN), be32), v32);
    DATAFORGE_TEST(int32 | be | ascii85, v32, encode(int8 | ascii85, be32));
    DATAFORGE_TEST(ascii85 | be | int32, encode(int8 | ascii85, be32), v32);
    DATAFORGE_TEST(int32 | le | z85, v32, encode(int8 | z85, le32));
    DATAFORGE_TEST(z85 | le | int32, encode(int8 | z85, le32), v32);
    DATAFORGE_TEST(base64 | le | int32, std::string("ewAAAMgBAAA="), (std::vector<uint32_t>{ 123, 456 }));

    // `be | int8` stays the plain big-endian bytes
    DATAFORGE_TEST(int16 | be | int8, v16, (std::vector<unsigned char>{ 0, 1, 0, 2, 0, 3, 3, 0xe8 }));
}

}

#endif // DATAFORGE_TEST_FULL_SUITE
