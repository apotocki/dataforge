/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The bitwise operations with a key, the shifts and rotations (basic/bitwise.hpp): CyberChef's own
// test vectors where it has them, otherwise values of CyberChef's algorithm (bitOp, rotlCarry,
// rotrCarry of src/core/lib/BitwiseOp.mjs, Rotate.mjs, ported to Python); the input in pieces of
// every size against one piece; the key position across pieces; the reverse direction; pull; the
// run-time chain; the errors.
#include "test_common.hpp"
#include "test_cipher_utils.hpp"

#include "dataforge/basic/bitwise.hpp"
#include "dataforge/push_converter.hpp"

#include <string>
#include <string_view>
#include <vector>

#if DATAFORGE_TEST_FULL_SUITE

namespace dataforge {

namespace {

using bytes = std::vector<unsigned char>;

// pulls the whole output, returns it as hex
template <typename ChainT>
std::string pull_all(ChainT chain, std::span<const unsigned char> input)
{
    bytes out;
    quark_pull_iterator it{ std::move(chain), input };
    for (auto sp = *it; !sp.empty(); sp = *it) {
        out.insert(out.end(), sp.begin(), sp.end());
        ++it;
    }
    return to_hex(out);
}

// the forward result in one piece, in pieces of every size up to the input size, and by pull; then
// the reverse direction gives the input back (when the operation has one)
template <typename QrkT>
void check(QrkT const& q, bytes const& input, std::string_view expected, bool reversible, std::string const& descr)
{
    for (size_t chunk = 1; chunk <= (std::max)(input.size(), size_t(1)); ++chunk) {
        EXPECT_EQ(push_chunked(int8 | q / int8, input, chunk), expected) << descr << ", pieces of " << chunk;
    }
    EXPECT_EQ(pull_all(int8 | q / int8, input), expected) << descr << ", pull";
    if (reversible) {
        bytes enc = from_hex(expected);
        for (size_t chunk = 1; chunk <= (std::max)(enc.size(), size_t(1)); ++chunk) {
            EXPECT_EQ(push_chunked(int8 / q | int8, enc, chunk), to_hex(input)) << descr << ", reverse, pieces of " << chunk;
        }
        EXPECT_EQ(pull_all(int8 / q | int8, enc), to_hex(input)) << descr << ", reverse pull";
    }
}

// CyberChef's "From Binary" input of its BitwiseOp tests
const bytes cc_bits = from_hex("55aaff00f00f33cc");

// a sample with zero bytes and bytes equal to their key byte (for null preserving)
const bytes sample = from_hex("48656c6c6f00576f726c64215a5a0000ff7f8001");
const bytes key3 = from_hex("5a0001");

}

TEST(BitwiseTest, cyberchef_vectors)
{
    // tests/operations/tests/BitwiseOp.mjs
    // 01010101 10101010 11111111 00000000 11110000 00001111 00110011 11001100
    check(shl_bits(1), cc_bits, "aa54fe00e01e6698", false, "Bit shift left 1");      // 10101010 01010100 ...
    check(shr_bits(1), cc_bits, "2a557f0078071966", false, "Bit shift right 1");     // 00101010 01010101 ...

    // tests/operations/tests/Rotate.mjs: "61 62 63 31 32 33"
    const bytes abc = from_hex("616263313233");
    check(rol_bits(1), abc, "c2c4c6626466", true, "Rotate left 1");
    check(ror_bits(1), abc, "b031b1981999", true, "Rotate right 1");
    check(rol_bits(2, bit_scope::data), abc, "85898cc4c8cd", true, "Rotate left 2, carry through");
    check(ror_bits(2, bit_scope::data), abc, "d85898cc4c8c", true, "Rotate right 2, carry through");
    check(rol_bits(1), bytes{}, "", true, "Rotate left: nothing");
    check(ror_bits(2, bit_scope::data), bytes{}, "", true, "Rotate right carry: nothing");
}

TEST(BitwiseTest, xor_schemes)
{
    struct vec { xor_scheme scheme; bool np; std::string_view out; };
    const vec vectors[] = {
        { xor_scheme::standard, false, "12656d366f010d6f73366420005a015aff7eda01" },
        { xor_scheme::standard, true, "12656d366f000d6f733664205a5a0000ff7eda01" },
        { xor_scheme::input_differential, false, "12656d240a6c3b00723b0b53363e215aa57f80fe" },
        { xor_scheme::input_differential, true, "12656d240a003b6f1e3b0b53363e0000a55edafe" },
        { xor_scheme::output_differential, false, "12656d7e0a6d29651f45013e1f5b3e1fa4419fa5" },
        { xor_scheme::output_differential, true, "12656d7e0a0029651f45013e1f5b0000a4419fa5" },
        { xor_scheme::cascade, false, "2d0900036f57381d1e08457b005a00ff80ff8101" },
        { xor_scheme::cascade, true, "2d096c036f00381d1e08457b5a5a000080ff8101" },
    };
    for (auto const& v : vectors) {
        std::string d = "xor scheme " + std::to_string(int(v.scheme)) + (v.np ? " null preserving" : "");
        check(xor_key(key3, v.scheme, v.np), sample, v.out, true, d);
        check(bitwise_qrk{ bitwise_op::xor_key, key3, 0, bit_scope::byte, v.scheme, v.np }, sample, v.out, true, d + " (bitwise_qrk)");
    }
    // a 1-byte key in the differential schemes: the key of byte i > 0 is byte i - 1
    const bytes k1 = { 0x10 };
    const bytes in = { 0x01, 0x02, 0x04, 0x08 };
    check(xor_key(k1, xor_scheme::input_differential), in, "1103060c", true, "input differential, 1-byte key");
    check(xor_key(k1, xor_scheme::output_differential), in, "1113171f", true, "output differential, 1-byte key");
    // the cascade needs no key
    check(xor_key(bytes{}, xor_scheme::cascade), in, "03060c08", true, "cascade, no key");
    check(xor_key(bytes{}, xor_scheme::cascade), bytes{ 0x7f }, "7f", true, "cascade, one byte");
}

TEST(BitwiseTest, keyed_ops)
{
    check(and_key(key3), sample, "4800004800005200004800015a00000000010000", false, "and");
    check(or_key(key3), sample, "5a656d7e6f015f6f737e64215a5a015aff7fda01", false, "or");
    check(add_key(key3), sample, "a2656dc66f01b16f73c66422b45a015aff80da01", true, "add");
    check(sub_key(key3), sample, "ee656b126ffffd6f71126420005affa6ff7e2601", true, "sub");
    check(not_bits(), sample, "b79a939390ffa8908d939bdea5a5ffff00807ffe", true, "not");
    check(xor_key(std::string{ "\xff" }), sample, "b79a939390ffa8908d939bdea5a5ffff00807ffe", true, "not as xor 0xff");
    check(sub_key(bytes{ 0x01 }), bytes{ 0x00, 0x80, 0xff }, "ff7ffe", true, "sub wraps");
    check(add_key(bytes{ 0x01 }), bytes{ 0x00, 0x80, 0xff }, "018100", true, "add wraps");

    // add and sub undo each other
    EXPECT_EQ(push_chunked(int8 / add_key(key3) | int8, sample, 7), push_chunked(int8 | sub_key(key3) / int8, sample, 7));
    EXPECT_EQ(push_chunked(int8 / sub_key(key3) | int8, sample, 7), push_chunked(int8 | add_key(key3) / int8, sample, 7));
}

TEST(BitwiseTest, key_position_across_pieces)
{
    // the key goes on from one piece to the next, also with single bytes pushed
    const bytes key = { 0x01, 0x02, 0x03, 0x04, 0x05 };
    bytes zeros(23, 0);
    std::string expected;
    for (size_t i = 0; i < zeros.size(); ++i) expected += to_hex(std::span{ &key[i % key.size()], 1 });
    check(xor_key(key), zeros, expected, true, "key position");

    bytes out;
    quark_push_iterator it{ int8 | xor_key(key) / int8, std::back_inserter(out) };
    for (unsigned char z : zeros) it << z;
    it.finish();
    EXPECT_EQ(to_hex(out), expected);

    // after finish() the key starts again
    out.clear();
    it << zeros;
    it.finish();
    EXPECT_EQ(to_hex(out), expected);
}

TEST(BitwiseTest, shifts_and_rotations)
{
    // each byte
    const bytes in = { 0x81, 0x3c, 0xff, 0x00 };
    check(shl_bits(3), in, "08e0f800", false, "shl 3");
    check(shr_bits(3), in, "10071f00", false, "shr 3");
    check(rol_bits(3), in, "0ce1ff00", true, "rol 3");
    check(ror_bits(3), in, "3087ff00", true, "ror 3");
    check(rol_bits(0), in, "813cff00", true, "rol 0");
    check(shl_bits(7), in, "80008000", false, "shl 7");

    // the whole data (data-wide shifts: the data as a big-endian number)
    struct vec { unsigned int n; std::string_view shl, shr, rol, ror; };
    const vec vectors[] = {
        { 1, "90cad8d8de00aedee4d8c842b4b40001feff0002", "2432b63637802bb7b9363210ad2d00007fbfc000",
             "90cad8d8de00aedee4d8c842b4b40001feff0002", "a432b63637802bb7b9363210ad2d00007fbfc000" },
        { 3, "432b63637802bb7b9363210ad2d00007fbfc0008", "090cad8d8de00aedee4d8c842b4b40001feff000",
             "432b63637802bb7b9363210ad2d00007fbfc000a", "290cad8d8de00aedee4d8c842b4b40001feff000" },
        { 7, "32b63637802bb7b9363210ad2d00007fbfc00080", "0090cad8d8de00aedee4d8c842b4b40001feff00",
             "32b63637802bb7b9363210ad2d00007fbfc000a4", "0290cad8d8de00aedee4d8c842b4b40001feff00" },
    };
    for (auto const& v : vectors) {
        std::string d = " " + std::to_string(v.n) + ", whole data";
        check(shl_bits(v.n, bit_scope::data), sample, v.shl, false, "shl" + d);
        check(shr_bits(v.n, bit_scope::data), sample, v.shr, false, "shr" + d);
        check(rol_bits(v.n, bit_scope::data), sample, v.rol, true, "rol" + d);
        check(ror_bits(v.n, bit_scope::data), sample, v.ror, true, "ror" + d);
    }
    check(shl_bits(4, bit_scope::data), bytes{ 0xab }, "b0", false, "shl, one byte");
    check(rol_bits(4, bit_scope::data), bytes{ 0xab }, "ba", true, "rol, one byte");
    check(ror_bits(4, bit_scope::data), bytes{ 0xab }, "ba", true, "ror, one byte");
    check(shr_bits(1, bit_scope::data), bytes{}, "", false, "shr, nothing");
}

TEST(BitwiseTest, runtime_chain)
{
    // the operation chosen at run time behind dynamic_push_converter
    for (bitwise_op op : { bitwise_op::xor_key, bitwise_op::add_key, bitwise_op::invert, bitwise_op::rol }) {
        bytes out;
        dynamic_push_converter<unsigned char> cvt{ int8 | bitwise_qrk{ op, key3, 3 } / int8, std::back_inserter(out) };
        cvt.push(std::span{ sample }.first(5));
        cvt.push(std::span{ sample }.subspan(5));
        cvt.finish();
        EXPECT_EQ(to_hex(out), push_chunked(int8 | bitwise_qrk{ op, key3, 3 } / int8, sample, sample.size())) << int(op);
    }
}

TEST(BitwiseTest, chains)
{
    // `q / int8` takes the output as bytes; the text encodings are not bytes either (`xor_key(k) | base16l`
    // and `base16l | sha256` do not compile: there is no such conversion)
    const bytes in = { 0x01, 0x02, 0x03 };
    std::string hex;
    (quark_push_iterator{ int8 | xor_key(bytes{ 0x10 }) / int8 | base16l, std::back_inserter(hex) } << in).finish();
    EXPECT_EQ(hex, "111213");

    bytes out;
    (quark_push_iterator{ base16l | int8 / xor_key(bytes{ 0x10 }) | int8, std::back_inserter(out) } << hex).finish();
    EXPECT_EQ(out, in);

    // the hex text "010203" as bytes, each ^ 0x01: '0' -> '1', '1' -> '0', '2' -> '3', '3' -> '2'
    std::string text;
    (quark_push_iterator{ int8 | base16l / int8 | xor_key(bytes{ 0x01 }) / int8, std::back_inserter(text) } << in).finish();
    EXPECT_EQ(text, "101312");
}

TEST(BitwiseTest, key_lifetime)
{
    // the converter copies the key
    auto key = std::make_unique<bytes>(key3);
    bytes out;
    quark_push_iterator it{ int8 | xor_key(*key) / int8, std::back_inserter(out) };
    std::fill(key->begin(), key->end(), static_cast<unsigned char>(0xee));
    key.reset();
    it << sample;
    it.finish();
    EXPECT_EQ(to_hex(out), "12656d366f010d6f73366420005a015aff7eda01");
}

TEST(BitwiseTest, errors)
{
    const bytes in = { 1, 2, 3 };
    EXPECT_THROW_PREFIX((void)push_chunked(int8 | xor_key(bytes{}) / int8, in, 1), "bitwise: empty key");
    EXPECT_THROW_PREFIX((void)push_chunked(int8 | add_key(std::string{}) / int8, in, 1), "bitwise: empty key");
    EXPECT_THROW_PREFIX((void)push_chunked(int8 | xor_key(bytes{}, xor_scheme::input_differential) / int8, in, 1), "bitwise: empty key");
    EXPECT_THROW_PREFIX((void)push_chunked(int8 | shl_bits(8) / int8, in, 1), "bitwise: wrong bit count");
    EXPECT_THROW_PREFIX((void)push_chunked(int8 | ror_bits(9, bit_scope::data) / int8, in, 1), "bitwise: wrong bit count");
    EXPECT_THROW_PREFIX((void)push_chunked(int8 / and_key(key3) | int8, in, 1), "bitwise: the operation has no reverse");
    EXPECT_THROW_PREFIX((void)push_chunked(int8 / shr_bits(1, bit_scope::data) | int8, in, 1), "bitwise: the operation has no reverse");
    EXPECT_THROW_PREFIX((void)push_chunked(int8 | bitwise_qrk{ bitwise_op::add_key, key3, 0, bit_scope::byte, xor_scheme::cascade } / int8, in, 1),
        "bitwise: the xor schemes and null preserving are for xor only");
}

}

#endif
