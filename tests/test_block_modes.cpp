/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// CBC with ciphertext stealing (CS1, CS2, CS3), CFB-8 and CFB-1, the paddings ISO/IEC 7816-4,
// ANSI X9.23 and ISO 10126
#include "test_common.hpp"
#include "test_cipher_utils.hpp"

#include "dataforge/ciphers/aes.hpp"
#include "dataforge/ciphers/aria.hpp"
#include "dataforge/ciphers/belt.hpp"
#include "dataforge/ciphers/blowfish.hpp"
#include "dataforge/ciphers/camellia.hpp"
#include "dataforge/ciphers/des.hpp"
#include "dataforge/ciphers/kuznyechik.hpp"
#include "dataforge/ciphers/magma.hpp"

#if DATAFORGE_TEST_FULL_SUITE

namespace dataforge {

using namespace std::literals::string_view_literals;

namespace {

// RFC 3962 Appendix B: AES-128 CBC with ciphertext stealing as in Kerberos (CS3), the IV is zero
struct hex_pair { const char* in; const char* out; };

const hex_pair rfc3962_vectors[] = {
    { "4920776f756c64206c696b652074686520",
      "c6353568f2bf8cb4d8a580362da7ff7f97" },
    { "4920776f756c64206c696b65207468652047656e6572616c20476175277320",
      "fc00783e0efdb2c1d445d4c8eff7ed2297687268d6ecccc0c07b25e25ecfe5" },
    { "4920776f756c64206c696b65207468652047656e6572616c2047617527732043",
      "39312523a78662d5be7fcbcc98ebf5a897687268d6ecccc0c07b25e25ecfe584" },
    { "4920776f756c64206c696b65207468652047656e6572616c20476175277320436869636b656e2c20706c656173652c",
      "97687268d6ecccc0c07b25e25ecfe584b3fffd940c16a18c1b5549d2f838029e39312523a78662d5be7fcbcc98ebf5" },
    { "4920776f756c64206c696b65207468652047656e6572616c20476175277320436869636b656e2c20706c656173652c20",
      "97687268d6ecccc0c07b25e25ecfe5849dad8bbb96c4cdc03bc103e1a194bbd839312523a78662d5be7fcbcc98ebf5a8" },
    { "4920776f756c64206c696b65207468652047656e6572616c20476175277320436869636b656e2c20706c656173652c20"
      "616e6420776f6e746f6e20736f75702e",
      "97687268d6ecccc0c07b25e25ecfe58439312523a78662d5be7fcbcc98ebf5a84807efe836ee89a526730dbc2f7bc840"
      "9dad8bbb96c4cdc03bc103e1a194bbd8" },
};

// OpenSSL 3.5 (EVP AES-128-CBC-CTS, CAMELLIA-128-CBC-CTS with the cts_mode parameter): key 000102..0f,
// IV f0e0d0..00, the plaintext is the first n bytes of cts_plaintext
const char cts_plaintext[] = "0c557f37abc3fdaaa17ac7d978a3b4a7110b2b494286720f1b567c377796f766372f2cf3b657b21bddc18f5ee0d4bc08"
    "26b5ec1edb0bdec596c3e13d1c502d071ed6e466cad703698ef834bf1727b02d";

struct cts_vector { int cipher; int variant; size_t n; const char* out; }; // cipher: 0 AES-128, 1 Camellia-128

const cts_vector cts_vectors[] = {
    { 0, 1, 16, "947f100ff64811271c20b21d89f1b81a" },
    { 0, 1, 17, "9485d0a3f13c7c126eca44f05516f4c066" },
    { 0, 1, 31, "947f100ff64811271c20b21d89f1b84d081515aac640acb00147639a1c9b05" },
    { 0, 1, 32, "947f100ff64811271c20b21d89f1b81a68076e5fc3c81a0aa08f4446740d048e" },
    { 0, 1, 33, "947f100ff64811271c20b21d89f1b81a68d3d656e5b7ef53b760634e697bb58d54" },
    { 0, 1, 47, "947f100ff64811271c20b21d89f1b81a68076e5fc3c81a0aa08f4446740d042335ce7235ff1c0e8191a6b53c5393b1" },
    { 0, 1, 48, "947f100ff64811271c20b21d89f1b81a68076e5fc3c81a0aa08f4446740d048ebe22b05e9aff28e83f3db71045a998dc" },
    { 0, 1, 63, "947f100ff64811271c20b21d89f1b81a68076e5fc3c81a0aa08f4446740d048ebe22b05e9aff28e83f3db71045a99878"
        "77dfa963fd3ce493fe61f568ed313a" },
    { 0, 1, 64, "947f100ff64811271c20b21d89f1b81a68076e5fc3c81a0aa08f4446740d048ebe22b05e9aff28e83f3db71045a998dc"
        "f1778b3b8e31511c6aeaeec0baf995f9" },
    { 0, 1, 80, "947f100ff64811271c20b21d89f1b81a68076e5fc3c81a0aa08f4446740d048ebe22b05e9aff28e83f3db71045a998dc"
        "f1778b3b8e31511c6aeaeec0baf995f95ae662f7bc6662a0444c6fe1955f58a2" },
    { 0, 2, 16, "947f100ff64811271c20b21d89f1b81a" },
    { 0, 2, 17, "85d0a3f13c7c126eca44f05516f4c06694" },
    { 0, 2, 31, "4d081515aac640acb00147639a1c9b05947f100ff64811271c20b21d89f1b8" },
    { 0, 2, 32, "947f100ff64811271c20b21d89f1b81a68076e5fc3c81a0aa08f4446740d048e" },
    { 0, 2, 33, "947f100ff64811271c20b21d89f1b81ad3d656e5b7ef53b760634e697bb58d5468" },
    { 0, 2, 47, "947f100ff64811271c20b21d89f1b81a2335ce7235ff1c0e8191a6b53c5393b168076e5fc3c81a0aa08f4446740d04" },
    { 0, 2, 48, "947f100ff64811271c20b21d89f1b81a68076e5fc3c81a0aa08f4446740d048ebe22b05e9aff28e83f3db71045a998dc" },
    { 0, 2, 63, "947f100ff64811271c20b21d89f1b81a68076e5fc3c81a0aa08f4446740d048e7877dfa963fd3ce493fe61f568ed313a"
        "be22b05e9aff28e83f3db71045a998" },
    { 0, 2, 64, "947f100ff64811271c20b21d89f1b81a68076e5fc3c81a0aa08f4446740d048ebe22b05e9aff28e83f3db71045a998dc"
        "f1778b3b8e31511c6aeaeec0baf995f9" },
    { 0, 2, 80, "947f100ff64811271c20b21d89f1b81a68076e5fc3c81a0aa08f4446740d048ebe22b05e9aff28e83f3db71045a998dc"
        "f1778b3b8e31511c6aeaeec0baf995f95ae662f7bc6662a0444c6fe1955f58a2" },
    { 0, 3, 16, "947f100ff64811271c20b21d89f1b81a" },
    { 0, 3, 17, "85d0a3f13c7c126eca44f05516f4c06694" },
    { 0, 3, 31, "4d081515aac640acb00147639a1c9b05947f100ff64811271c20b21d89f1b8" },
    { 0, 3, 32, "68076e5fc3c81a0aa08f4446740d048e947f100ff64811271c20b21d89f1b81a" },
    { 0, 3, 33, "947f100ff64811271c20b21d89f1b81ad3d656e5b7ef53b760634e697bb58d5468" },
    { 0, 3, 47, "947f100ff64811271c20b21d89f1b81a2335ce7235ff1c0e8191a6b53c5393b168076e5fc3c81a0aa08f4446740d04" },
    { 0, 3, 48, "947f100ff64811271c20b21d89f1b81abe22b05e9aff28e83f3db71045a998dc68076e5fc3c81a0aa08f4446740d048e" },
    { 0, 3, 63, "947f100ff64811271c20b21d89f1b81a68076e5fc3c81a0aa08f4446740d048e7877dfa963fd3ce493fe61f568ed313a"
        "be22b05e9aff28e83f3db71045a998" },
    { 0, 3, 64, "947f100ff64811271c20b21d89f1b81a68076e5fc3c81a0aa08f4446740d048ef1778b3b8e31511c6aeaeec0baf995f9"
        "be22b05e9aff28e83f3db71045a998dc" },
    { 0, 3, 80, "947f100ff64811271c20b21d89f1b81a68076e5fc3c81a0aa08f4446740d048ebe22b05e9aff28e83f3db71045a998dc"
        "5ae662f7bc6662a0444c6fe1955f58a2f1778b3b8e31511c6aeaeec0baf995f9" },
    { 1, 1, 16, "25a5e4e47604e98df4bb61bdd9deff88" },
    { 1, 1, 17, "255f2a998b98922168589683256425728a" },
    { 1, 1, 31, "25a5e4e47604e98df4bb61bdd9deff8b95495d138b5ba90efe1fa2c0e112e6" },
    { 1, 1, 32, "25a5e4e47604e98df4bb61bdd9deff88ba39963e69f04423e073f6c4da1c152b" },
    { 1, 1, 33, "25a5e4e47604e98df4bb61bdd9deff88bad57df8314a566bcdc6392ac2d8a9f64b" },
    { 1, 1, 47, "25a5e4e47604e98df4bb61bdd9deff88ba39963e69f04423e073f6c4da1c156a3a7deef78365aab5bee419cb03f654" },
    { 1, 1, 48, "25a5e4e47604e98df4bb61bdd9deff88ba39963e69f04423e073f6c4da1c152b6d9a21fccb3be9bc6d2430fadeb4a1d6" },
    { 1, 1, 63, "25a5e4e47604e98df4bb61bdd9deff88ba39963e69f04423e073f6c4da1c152b6d9a21fccb3be9bc6d2430fadeb4a164"
        "1e4dce3f42c6e7e1eebb36809c972b" },
    { 1, 1, 64, "25a5e4e47604e98df4bb61bdd9deff88ba39963e69f04423e073f6c4da1c152b6d9a21fccb3be9bc6d2430fadeb4a1d6"
        "5004f1a88d44bd55a2a32e30dbbdc55d" },
    { 1, 1, 80, "25a5e4e47604e98df4bb61bdd9deff88ba39963e69f04423e073f6c4da1c152b6d9a21fccb3be9bc6d2430fadeb4a1d6"
        "5004f1a88d44bd55a2a32e30dbbdc55dac7aa71aee139647cb8cf74c9c5b73cb" },
    { 1, 2, 16, "25a5e4e47604e98df4bb61bdd9deff88" },
    { 1, 2, 17, "5f2a998b98922168589683256425728a25" },
    { 1, 2, 31, "8b95495d138b5ba90efe1fa2c0e112e625a5e4e47604e98df4bb61bdd9deff" },
    { 1, 2, 32, "25a5e4e47604e98df4bb61bdd9deff88ba39963e69f04423e073f6c4da1c152b" },
    { 1, 2, 33, "25a5e4e47604e98df4bb61bdd9deff88d57df8314a566bcdc6392ac2d8a9f64bba" },
    { 1, 2, 47, "25a5e4e47604e98df4bb61bdd9deff886a3a7deef78365aab5bee419cb03f654ba39963e69f04423e073f6c4da1c15" },
    { 1, 2, 48, "25a5e4e47604e98df4bb61bdd9deff88ba39963e69f04423e073f6c4da1c152b6d9a21fccb3be9bc6d2430fadeb4a1d6" },
    { 1, 2, 63, "25a5e4e47604e98df4bb61bdd9deff88ba39963e69f04423e073f6c4da1c152b641e4dce3f42c6e7e1eebb36809c972b"
        "6d9a21fccb3be9bc6d2430fadeb4a1" },
    { 1, 2, 64, "25a5e4e47604e98df4bb61bdd9deff88ba39963e69f04423e073f6c4da1c152b6d9a21fccb3be9bc6d2430fadeb4a1d6"
        "5004f1a88d44bd55a2a32e30dbbdc55d" },
    { 1, 2, 80, "25a5e4e47604e98df4bb61bdd9deff88ba39963e69f04423e073f6c4da1c152b6d9a21fccb3be9bc6d2430fadeb4a1d6"
        "5004f1a88d44bd55a2a32e30dbbdc55dac7aa71aee139647cb8cf74c9c5b73cb" },
    { 1, 3, 16, "25a5e4e47604e98df4bb61bdd9deff88" },
    { 1, 3, 17, "5f2a998b98922168589683256425728a25" },
    { 1, 3, 31, "8b95495d138b5ba90efe1fa2c0e112e625a5e4e47604e98df4bb61bdd9deff" },
    { 1, 3, 32, "ba39963e69f04423e073f6c4da1c152b25a5e4e47604e98df4bb61bdd9deff88" },
    { 1, 3, 33, "25a5e4e47604e98df4bb61bdd9deff88d57df8314a566bcdc6392ac2d8a9f64bba" },
    { 1, 3, 47, "25a5e4e47604e98df4bb61bdd9deff886a3a7deef78365aab5bee419cb03f654ba39963e69f04423e073f6c4da1c15" },
    { 1, 3, 48, "25a5e4e47604e98df4bb61bdd9deff886d9a21fccb3be9bc6d2430fadeb4a1d6ba39963e69f04423e073f6c4da1c152b" },
    { 1, 3, 63, "25a5e4e47604e98df4bb61bdd9deff88ba39963e69f04423e073f6c4da1c152b641e4dce3f42c6e7e1eebb36809c972b"
        "6d9a21fccb3be9bc6d2430fadeb4a1" },
    { 1, 3, 64, "25a5e4e47604e98df4bb61bdd9deff88ba39963e69f04423e073f6c4da1c152b5004f1a88d44bd55a2a32e30dbbdc55d"
        "6d9a21fccb3be9bc6d2430fadeb4a1d6" },
    { 1, 3, 80, "25a5e4e47604e98df4bb61bdd9deff88ba39963e69f04423e073f6c4da1c152b6d9a21fccb3be9bc6d2430fadeb4a1d6"
        "ac7aa71aee139647cb8cf74c9c5b73cb5004f1a88d44bd55a2a32e30dbbdc55d" },
};

// OpenSSL 3.5 (EVP *-CFB8, *-CFB1): the first 37 bytes of cts_plaintext, IV f0e0d0..00 (8 bytes for 3DES)
struct cfb_vector { const char* cipher; const char* out; };

const cfb_vector cfb_vectors[] = {
    { "AES-128-CFB8", "7ba18612f46ee23a20308dc8666e40021241bced72e720ff561b423f0cbaea24bd5e36ea38" },
    { "AES-128-CFB1", "015ecb1e44b5e1ef701db688186f858c7e531294dac9afe3e81a6451a9b4bf66e63e141c58" },
    { "AES-256-CFB8", "fd099513e652dc36eb005650810e43ded1c2af6021b03177dda8481d4681b1ac8e33198ae9" },
    { "AES-256-CFB1", "f79868bf2a07e9baa1e63f5820fa35663abb7ebed8f2a71bf9a0e298833dce4a36e8fbb120" },
    { "CAMELLIA-128-CFB8", "0be813187af7954647df96e21f51d007bcaa17b42831d5a65d41869f2c67e29a346b449664" },
    { "ARIA-128-CFB1", "6479a158bd47175c30d347188d7762ebc2842391509b033e84db98ca23ce7c16457ff9c27d" },
    { "DES-EDE3-CFB8", "c1ee86ffc657ae5755d8e6819b9d6dcbe38184c380a514246e4ee3e20792351c0092c8449f" },
    { "DES-EDE3-CFB1", "92d61c3bf8c838fd3af059d5d7fddedd8e1434cd8a475b9c8cbea860572a801b7686d756ba" },
};

std::vector<unsigned char> make_data(size_t n, unsigned int mul = 7, unsigned int add = 3)
{
    std::vector<unsigned char> r(n);
    for (size_t i = 0; i < n; ++i) r[i] = static_cast<unsigned char>(i * mul + add);
    return r;
}

std::vector<unsigned char> convert(auto chain, std::span<const unsigned char> in)
{
    std::vector<unsigned char> out;
    (quark_push_iterator{ std::move(chain), std::back_inserter(out) } << in).finish();
    return out;
}

padding_type cs_of(int variant)
{
    return variant == 1 ? padding_type::cs1 : (variant == 2 ? padding_type::cs2 : padding_type::cs3);
}

// the cs1/cs2/cs3 relations to plain CBC for any cipher: mk(pt) gives the cipher quark with cbc(iv, pt)
template <typename MakeT>
void check_cts_relations(MakeT mk, size_t bsz, const char* name)
{
    for (size_t n = bsz; n <= 4 * bsz + 1; ++n) {
        auto p = make_data(n);
        auto c1 = convert(int8 | mk(padding_type::cs1) / int8, p);
        auto c2 = convert(int8 | mk(padding_type::cs2) / int8, p);
        auto c3 = convert(int8 | mk(padding_type::cs3) / int8, p);
        ASSERT_EQ(c1.size(), n) << name << ' ' << n;
        ASSERT_EQ(c2.size(), n) << name << ' ' << n;
        ASSERT_EQ(c3.size(), n) << name << ' ' << n;
        const size_t d = n % bsz;
        if (d == 0) {
            // CS1 and CS2: plain CBC; CS3: plain CBC with the last two blocks swapped
            auto plain = convert(int8 | mk(padding_type::none) / int8, p);
            EXPECT_EQ(to_hex(c1), to_hex(plain)) << name << ' ' << n;
            EXPECT_EQ(to_hex(c2), to_hex(plain)) << name << ' ' << n;
            if (n >= 2 * bsz) std::swap_ranges(plain.end() - 2 * bsz, plain.end() - bsz, plain.end() - bsz);
            EXPECT_EQ(to_hex(c3), to_hex(plain)) << name << ' ' << n;
        } else {
            // CS2 = CS3; CS1 has the partial block C(n-1)* before the full one
            EXPECT_EQ(to_hex(c2), to_hex(c3)) << name << ' ' << n;
            std::vector<unsigned char> sw(c2.begin(), c2.end() - bsz - d);
            sw.insert(sw.end(), c2.end() - d, c2.end());
            sw.insert(sw.end(), c2.end() - bsz - d, c2.end() - d);
            EXPECT_EQ(to_hex(c1), to_hex(sw)) << name << ' ' << n;
            // the same as the ciphertext stealing of padding_type::none
            EXPECT_EQ(to_hex(c2), to_hex(convert(int8 | mk(padding_type::none) / int8, p))) << name << ' ' << n;
        }
        for (auto pt : { padding_type::cs1, padding_type::cs2, padding_type::cs3 }) {
            auto c = pt == padding_type::cs1 ? c1 : (pt == padding_type::cs2 ? c2 : c3);
            EXPECT_EQ(to_hex(convert(int8 / mk(pt) | int8, c)), to_hex(p)) << name << ' ' << n;
            for (size_t chunk : { 1, 3, 8, 17 }) {
                EXPECT_EQ(push_chunked(int8 | mk(pt) / int8, p, chunk), to_hex(c)) << name << ' ' << n << ' ' << chunk;
                EXPECT_EQ(push_chunked(int8 / mk(pt) | int8, c, chunk), to_hex(p)) << name << ' ' << n << ' ' << chunk;
            }
        }
    }
}

}

void cts_test()
{
    const auto zero_iv = from_hex("00000000000000000000000000000000");
    const auto rkey = "chicken teriyaki"_bs;
    for (auto const& v : rfc3962_vectors) {
        DATAFORGE_TEST(base16l | int8 | aes(128, rkey, cbc(zero_iv, padding_type::cs3)) / int8 | base16l, std::string{ v.in }, std::string{ v.out });
        DATAFORGE_TEST(base16l | int8 / aes(128, rkey, cbc(zero_iv, padding_type::cs3)) | int8 | base16l, std::string{ v.out }, std::string{ v.in });
    }

    const auto key = from_hex("000102030405060708090a0b0c0d0e0f");
    const auto iv = from_hex("f0e0d0c0b0a090807060504030201000");
    const std::string pt_hex{ cts_plaintext };
    for (auto const& v : cts_vectors) {
        const std::string in = pt_hex.substr(0, 2 * v.n), out{ v.out };
        const auto pt = cs_of(v.variant);
        if (v.cipher == 0) {
            DATAFORGE_TEST(base16l | int8 | aes(128, key, cbc(iv, pt)) / int8 | base16l, in, out);
            DATAFORGE_TEST(base16l | int8 / aes(128, key, cbc(iv, pt)) | int8 | base16l, out, in);
        } else {
            DATAFORGE_TEST(base16l | int8 | camellia(key, cbc(iv, pt)) / int8 | base16l, in, out);
            DATAFORGE_TEST(base16l | int8 / camellia(key, cbc(iv, pt)) | int8 | base16l, out, in);
        }
    }

    // 64 and 128-bit blocks, ciphers with their own conventions (belt, Magma)
    const auto iv8 = from_hex("1122334455667788");
    const auto key24 = make_data(24, 5, 1), key32 = make_data(32, 3, 9);
    check_cts_relations([&](padding_type pt) { return aes(128, key, cbc(iv, pt)); }, 16, "aes");
    check_cts_relations([&](padding_type pt) { return des(3, key24, cbc(iv8, pt)); }, 8, "3des");
    check_cts_relations([&](padding_type pt) { return blowfish(false, key, cbc(iv8, pt)); }, 8, "blowfish");
    check_cts_relations([&](padding_type pt) { return magma(key32, cbc(iv8, pt)); }, 8, "magma");
    check_cts_relations([&](padding_type pt) { return kuznyechik(key32, cbc(iv, pt)); }, 16, "kuznyechik");
    check_cts_relations([&](padding_type pt) { return belt(key32, cbc(iv, pt)); }, 16, "belt");

    // a tampered ciphertext decrypts to a different plaintext of the same length (no authentication)
    {
        auto p = make_data(37);
        auto c = convert(int8 | aes(128, key, cbc(iv, padding_type::cs3)) / int8, p);
        c[36] ^= 1;
        auto q = convert(int8 / aes(128, key, cbc(iv, padding_type::cs3)) | int8, c);
        EXPECT_EQ(q.size(), p.size());
        EXPECT_NE(to_hex(q), to_hex(p));
    }

    // empty input: empty output; less than one block: an error
    DATAFORGE_TEST(base16l | int8 | aes(128, key, cbc(iv, padding_type::cs1)) / int8 | base16l, ""sv, ""sv);
    DATAFORGE_TEST(base16l | int8 / aes(128, key, cbc(iv, padding_type::cs3)) | int8 | base16l, ""sv, ""sv);
    for (auto pt : { padding_type::cs1, padding_type::cs2, padding_type::cs3 }) {
        const auto short_in = make_data(15);
        EXPECT_THROW_PREFIX((void)push_chunked(int8 | aes(128, key, cbc(iv, pt)) / int8, short_in, 4), "insufficient input data");
        EXPECT_THROW_PREFIX((void)push_chunked(int8 / aes(128, key, cbc(iv, pt)) | int8, short_in, 4), "insufficient input data");
        pull_expect_error(int8 | aes(128, key, cbc(iv, pt)) / int8, short_in, "insufficient input data");
        pull_expect_error(int8 / aes(128, key, cbc(iv, pt)) | int8, short_in, "insufficient input data");
    }

    // ciphertext stealing is defined for CBC only
    const char* cbc_only = "ciphertext stealing (padding_type::cs1, cs2, cs3) is defined for CBC only";
    EXPECT_THROW_PREFIX((void)push_chunked(int8 | aes(128, key, ecb(padding_type::cs3)) / int8, key, 16), cbc_only);
    EXPECT_THROW_PREFIX((void)push_chunked(int8 | aes(128, key, pcbc(iv, padding_type::cs1)) / int8, key, 16), cbc_only);
    EXPECT_THROW_PREFIX((void)push_chunked(int8 / aes(128, key, ctr(iv, padding_type::cs2)) | int8, key, 16), cbc_only);

    // the converter is reusable after finish
    {
        std::vector<unsigned char> out;
        quark_push_iterator it{ int8 | aes(128, key, cbc(iv, padding_type::cs3)) / int8, std::back_inserter(out) };
        auto p = from_hex(pt_hex.substr(0, 2 * 47));
        it << p;
        it.finish();
        it << p;
        it.finish();
        const std::string c47 = "947f100ff64811271c20b21d89f1b81a2335ce7235ff1c0e8191a6b53c5393b168076e5fc3c81a0aa08f4446740d04";
        EXPECT_EQ(to_hex(out), c47 + c47);
    }
}

void cfb_segment_test()
{
    // NIST SP 800-38A F.3.7 (CFB8-AES128) and F.3.1 (CFB1-AES128, the first 16 bits); the rest of the
    // CFB-1 output is from OpenSSL
    const auto nkey = from_hex("2b7e151628aed2a6abf7158809cf4f3c");
    const auto niv = from_hex("000102030405060708090a0b0c0d0e0f");
    DATAFORGE_TEST(base16l | int8 | aes(128, nkey, cfb8(niv)) / int8 | base16l, "6bc1bee22e409f96e93d7e117393172aae2d"sv, "3b79424c9c0dd436bace9e0ed4586a4f32b9"sv);
    DATAFORGE_TEST(base16l | int8 / aes(128, nkey, cfb8(niv)) | int8 | base16l, "3b79424c9c0dd436bace9e0ed4586a4f32b9"sv, "6bc1bee22e409f96e93d7e117393172aae2d"sv);
    DATAFORGE_TEST(base16l | int8 | aes(128, nkey, cfb1(niv)) / int8 | base16l, "6bc1"sv, "68b3"sv);
    DATAFORGE_TEST(base16l | int8 | aes(128, nkey, cfb1(niv)) / int8 | base16l, "6bc1bee22e409f96e93d7e117393172aae2d"sv, "68b3a264f838f5f8c3101070d1ab4c2e22e7"sv);
    DATAFORGE_TEST(base16l | int8 / aes(128, nkey, cfb1(niv)) | int8 | base16l, "68b3a264f838f5f8c3101070d1ab4c2e22e7"sv, "6bc1bee22e409f96e93d7e117393172aae2d"sv);

    const auto key = from_hex("000102030405060708090a0b0c0d0e0f");
    const auto key24 = make_data(24, 1, 0), key32 = make_data(32, 1, 0);
    const auto iv = from_hex("f0e0d0c0b0a090807060504030201000");
    const auto iv8 = from_hex("f0e0d0c0b0a09080");
    const std::string in = std::string{ cts_plaintext }.substr(0, 74);
    for (auto const& v : cfb_vectors) {
        const std::string name{ v.cipher }, out{ v.out };
        auto check = [&](auto q) {
            DATAFORGE_TEST(base16l | int8 | q / int8 | base16l, in, out);
            DATAFORGE_TEST(base16l | int8 / q | int8 | base16l, out, in);
            auto p = from_hex(in);
            for (size_t chunk : { 1, 2, 5, 16 }) {
                EXPECT_EQ(push_chunked(int8 | q / int8, p, chunk), out) << name << ' ' << chunk;
            }
        };
        if (name == "AES-128-CFB8") check(aes(128, key, cfb8(iv)));
        else if (name == "AES-128-CFB1") check(aes(128, key, cfb1(iv)));
        else if (name == "AES-256-CFB8") check(aes(128, key32, cfb8(iv)));
        else if (name == "AES-256-CFB1") check(aes(128, key32, cfb1(iv)));
        else if (name == "CAMELLIA-128-CFB8") check(camellia(key, cfb8(iv)));
        else if (name == "ARIA-128-CFB1") check(aria(key, cfb1(iv)));
        else if (name == "DES-EDE3-CFB8") check(des(3, key24, cfb8(iv8)));
        else if (name == "DES-EDE3-CFB1") check(des(3, key24, cfb1(iv8)));
        else ADD_FAILURE() << "unknown vector " << name;
    }

    // with a full-block register the first byte of CFB-8 is the first byte of CFB
    {
        auto p = make_data(1);
        EXPECT_EQ(to_hex(convert(int8 | aes(128, key, cfb8(iv)) / int8, p)), to_hex(convert(int8 | aes(128, key, cfb(iv)) / int8, p)));
    }

    // no padding with CFB-8 and CFB-1
    block_cipher_mode m = cfb8(iv);
    m.pt = padding_type::pkcs;
    EXPECT_THROW_PREFIX((void)push_chunked(int8 | aes(128, key, m) / int8, key, 16), "CFB-8 and CFB-1 take no padding");
    m = cfb1(iv);
    m.pt = padding_type::zero;
    EXPECT_THROW_PREFIX((void)push_chunked(int8 / aes(128, key, m) | int8, key, 16), "CFB-8 and CFB-1 take no padding");
}

namespace {

// the padding bytes for psz (1 to the block size) as the pad type adds them, the random bytes of
// ISO 10126 excluded
std::vector<unsigned char> padding_bytes(padding_type pt, size_t psz)
{
    std::vector<unsigned char> r(psz, 0);
    switch (pt) {
    case padding_type::pkcs: std::fill(r.begin(), r.end(), static_cast<unsigned char>(psz)); break;
    case padding_type::iso7816: r[0] = 0x80; break;
    case padding_type::ansi_x923: r.back() = static_cast<unsigned char>(psz); break;
    default: break;
    }
    return r;
}

template <typename MakeT>
void check_padding(MakeT mk, size_t bsz, const char* name)
{
    for (auto pt : { padding_type::pkcs, padding_type::iso7816, padding_type::ansi_x923, padding_type::iso10126 }) {
        for (size_t n = 0; n <= 3 * bsz + 1; ++n) {
            auto p = make_data(n);
            const size_t psz = bsz - n % bsz;
            auto c = convert(int8 | mk(pt) / int8, p);
            ASSERT_EQ(c.size(), n + psz) << name << ' ' << (int)pt << ' ' << n;
            // the padded plaintext, decrypted without removing the padding
            auto padded = convert(int8 / mk(padding_type::zero) | int8, c);
            ASSERT_EQ(padded.size(), n + psz);
            EXPECT_EQ(to_hex(std::span{ padded }.first(n)), to_hex(p)) << name << ' ' << (int)pt << ' ' << n;
            auto pad = padding_bytes(pt, psz);
            if (pt == padding_type::iso10126) {
                EXPECT_EQ(padded.back(), psz) << name << ' ' << n;
            } else {
                EXPECT_EQ(to_hex(std::span{ padded }.subspan(n)), to_hex(pad)) << name << ' ' << (int)pt << ' ' << n;
                // the same as the encryption of the padded plaintext without padding
                auto pp = p;
                pp.insert(pp.end(), pad.begin(), pad.end());
                EXPECT_EQ(to_hex(convert(int8 | mk(padding_type::zero) / int8, pp)), to_hex(c)) << name << ' ' << (int)pt << ' ' << n;
            }
            // decryption removes it, in push (any chunks) and pull
            EXPECT_EQ(to_hex(convert(int8 / mk(pt) | int8, c)), to_hex(p)) << name << ' ' << (int)pt << ' ' << n;
            for (size_t chunk : { 1, 5, 16 }) {
                EXPECT_EQ(push_chunked(int8 / mk(pt) | int8, c, chunk), to_hex(p)) << name << ' ' << (int)pt << ' ' << n << ' ' << chunk;
            }
            dataforge_pull_test(int8 / mk(pt) | int8, c, p, name);
        }
    }

    // wrong paddings: the last block decrypts to `last`
    auto wrong = [&](padding_type pt, std::vector<unsigned char> last) {
        auto c = convert(int8 | mk(padding_type::zero) / int8, last);
        EXPECT_THROW_PREFIX((void)push_chunked(int8 / mk(pt) | int8, c, 3), "wrong padding");
        pull_expect_error(int8 / mk(pt) | int8, c, "wrong padding");
    };
    std::vector<unsigned char> zeros(bsz, 0), big(bsz, 0x11), x923bad(bsz, 0), iso7816bad(bsz, 0);
    big.back() = static_cast<unsigned char>(bsz + 1);
    x923bad[bsz - 2] = 1; x923bad.back() = 3;     // a non-zero byte in the X9.23 padding
    iso7816bad[bsz - 2] = 0x81;                   // zeros after a byte other than 0x80
    for (auto pt : { padding_type::pkcs, padding_type::iso7816, padding_type::ansi_x923, padding_type::iso10126 }) wrong(pt, zeros);
    for (auto pt : { padding_type::pkcs, padding_type::ansi_x923, padding_type::iso10126 }) wrong(pt, big);
    wrong(padding_type::ansi_x923, x923bad);
    wrong(padding_type::pkcs, x923bad);
    wrong(padding_type::iso7816, iso7816bad);
    // ISO 10126 checks the length only
    EXPECT_EQ(to_hex(convert(int8 / mk(padding_type::iso10126) | int8, convert(int8 | mk(padding_type::zero) / int8, x923bad))),
        to_hex(std::span{ x923bad }.first(bsz - 3))) << name;
    // a whole block of ISO/IEC 7816-4 padding
    std::vector<unsigned char> full(bsz, 0);
    full[0] = 0x80;
    EXPECT_EQ(convert(int8 / mk(padding_type::iso7816) | int8, convert(int8 | mk(padding_type::zero) / int8, full)).size(), 0u) << name;
    // an incomplete ciphertext
    auto c = convert(int8 | mk(padding_type::pkcs) / int8, make_data(bsz));
    c.pop_back();
    EXPECT_THROW_PREFIX((void)push_chunked(int8 / mk(padding_type::iso7816) | int8, c, 4), "insufficient input data");
}

}

void padding_test()
{
    const auto key = from_hex("000102030405060708090a0b0c0d0e0f");
    const auto iv = from_hex("f0e0d0c0b0a090807060504030201000");
    const auto iv8 = from_hex("f0e0d0c0b0a09080");
    const auto key24 = make_data(24, 5, 1), key32 = make_data(32, 3, 9);
    check_padding([&](padding_type pt) { return aes(128, key, cbc(iv, pt)); }, 16, "aes-cbc");
    check_padding([&](padding_type pt) { return aes(128, key, ecb(pt)); }, 16, "aes-ecb");
    check_padding([&](padding_type pt) { return des(3, key24, cbc(iv8, pt)); }, 8, "3des-cbc");
    check_padding([&](padding_type pt) { return magma(key32, ecb(pt)); }, 8, "magma-ecb");
    check_padding([&](padding_type pt) { return kuznyechik(key32, pcbc(iv, pt)); }, 16, "kuznyechik-pcbc");
    check_padding([&](padding_type pt) { return belt(key32, cbc(iv, pt)); }, 16, "belt-cbc");

    // OpenSSL enc -aes-128-cbc (PKCS#7) for the same key and IV agrees with the PKCS#7 relation above;
    // ISO 10126 padding differs from run to run
    auto p = make_data(20);
    EXPECT_NE(to_hex(convert(int8 | aes(128, key, cbc(iv, padding_type::iso10126)) / int8, p)),
        to_hex(convert(int8 | aes(128, key, cbc(iv, padding_type::iso10126)) / int8, p)));
}

namespace {

// CFB, OFB, CTR: decryption with padding_type::zero takes data of any length, as other programs write it (no padding),
// and gives the same as padding_type::none; mk(mode object)
template <typename MakeT>
void check_stream_zero_padding(MakeT mk, std::vector<unsigned char> const& iv, const char* name)
{
    const size_t bsz = iv.size();
    for (auto cm : { cipher_mode_type::CFB, cipher_mode_type::OFB, cipher_mode_type::CTR }) {
        for (size_t n = 0; n <= 4 * bsz + 1; ++n) {
            SCOPED_TRACE(std::string(name) + ", mode " + std::to_string((int)cm) + ", size " + std::to_string(n));
            auto p = make_data(n);
            auto c = convert(int8 | mk({ cm, iv, padding_type::none }) / int8, p);
            ASSERT_EQ(c.size(), n);
            EXPECT_EQ(to_hex(convert(int8 / mk({ cm, iv, padding_type::zero }) | int8, c)), to_hex(p));
            for (size_t chunk : { size_t{ 1 }, size_t{ 5 }, bsz - 1, bsz, bsz + 1, 3 * bsz }) {
                EXPECT_EQ(push_chunked(int8 / mk({ cm, iv, padding_type::zero }) | int8, c, chunk), to_hex(p)) << "chunk " << chunk;
            }
            dataforge_pull_test(int8 / mk({ cm, iv, padding_type::zero }) | int8, c, p, name);

            // encryption still fills the last block, and decryption leaves the zeros there
            auto padded = p;
            padded.resize((n + bsz - 1) / bsz * bsz, 0);
            auto cz = convert(int8 | mk({ cm, iv, padding_type::zero }) / int8, p);
            ASSERT_EQ(cz.size(), padded.size());
            EXPECT_EQ(to_hex(std::span{ cz }.first(n)), to_hex(c));
            EXPECT_EQ(to_hex(convert(int8 / mk({ cm, iv, padding_type::zero }) | int8, cz)), to_hex(padded));
            dataforge_pull_test(int8 / mk({ cm, iv, padding_type::zero }) | int8, cz, padded, name);

            // the paddings that are removed need whole blocks
            if (n % bsz) {
                EXPECT_THROW_PREFIX((void)push_chunked(int8 / mk({ cm, iv, padding_type::pkcs }) | int8, c, 5), "insufficient input data");
                pull_expect_error(int8 / mk({ cm, iv, padding_type::pkcs }) | int8, c, "insufficient input data");
            }
        }
    }
    // in the block modes an incomplete block is an error
    for (auto cm : { cipher_mode_type::ECB, cipher_mode_type::CBC, cipher_mode_type::PCBC }) {
        for (size_t n : { size_t{ 1 }, bsz - 1, bsz + 1, 3 * bsz - 1 }) {
            SCOPED_TRACE(std::string(name) + ", mode " + std::to_string((int)cm) + ", size " + std::to_string(n));
            EXPECT_THROW_PREFIX((void)push_chunked(int8 / mk({ cm, iv, padding_type::zero }) | int8, make_data(n), 5), "insufficient input data");
            pull_expect_error(int8 / mk({ cm, iv, padding_type::zero }) | int8, make_data(n), "insufficient input data");
        }
    }
}

}

void stream_zero_padding_test()
{
    const auto key = from_hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    const auto iv = from_hex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
    const auto iv8 = from_hex("f0f1f2f3f4f5f6f7");
    const auto iv32 = make_data(32, 7, 3), key24 = make_data(24, 5, 1);

    // OpenSSL enc -aes-256-ctr, -cfb, -ofb
    const std::string text = "The quick brown fox jumps over the lazy dog";
    const std::pair<cipher_mode_type, const char*> vectors[] = {
        { cipher_mode_type::CTR, "c668a8ad52e3e9a8314984262f450d34ac3003609b5f59b11d873a572f05a6faf109013775628cb81cea47" },
        { cipher_mode_type::CFB, "c668a8ad52e3e9a8314984262f450d34bde46567508dd25ad3930ca26727c2cefa6fd3972af6f01f3f64a4" },
        { cipher_mode_type::OFB, "c668a8ad52e3e9a8314984262f450d34ce4bd4ff81bfeb74cc65e5e7713c3faf24c836f72c13cefbcabffd" },
    };
    for (auto const& [cm, hex] : vectors) {
        auto p = convert(int8 / aes(128, key, cm, iv, padding_type::zero) | int8, from_hex(hex));
        EXPECT_EQ(std::string(p.begin(), p.end()), text) << (int)cm;
    }

    using bcm = block_cipher_mode;
    check_stream_zero_padding([&](bcm m) { return aes(128, key, m); }, iv, "aes");
    check_stream_zero_padding([&](bcm m) { return aes(256, key, m); }, iv32, "rijndael-256");
    check_stream_zero_padding([&](bcm m) { return des(3, key24, m); }, iv8, "3des");
    check_stream_zero_padding([&](bcm m) { return blowfish(true, key, m); }, iv8, "blowfish");
    check_stream_zero_padding([&](bcm m) { return belt(key, m); }, iv, "belt");
    check_stream_zero_padding([&](bcm m) { return kuznyechik(key, m); }, iv, "kuznyechik");
    check_stream_zero_padding([&](bcm m) { return magma(key, m); }, iv8, "magma");
}

}

#endif
